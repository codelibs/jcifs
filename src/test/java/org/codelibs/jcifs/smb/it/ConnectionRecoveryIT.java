/*
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */
package org.codelibs.jcifs.smb.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.Future;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.List;
import java.util.ArrayList;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * What a client does when the server, or the way to it, lets it down between two requests.
 */
class ConnectionRecoveryIT extends AbstractSmbIT {

    private static final int DELETES = 30;

    /** The client asks a server for 512 credits, and each of these takes some, so they cannot all be sent at once. */
    private static final int WAITING_REQUESTS = 600;

    /** The SMB2 header: the command at 12, the session id at 40. */
    private static final int SMB2_CREATE = 5;
    private static final int SESSION_ID_OFFSET = 40;

    @Test
    @RequiresDialect(DialectVersion.SMB202)
    @DisplayName("a request for a session the server does not have is sent again on a new one")
    void deletedSessionIsSetUpAgain() throws Exception {
        final CIFSContext context = server().context();
        try (SmbFile dir = createWorkDir(context, server().share())) {
            try (SmbFile file = writeFile(dir, "kept.txt", "contents"); TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
                final AtomicBoolean armed = new AtomicBoolean();
                final AtomicBoolean altered = new AtomicBoolean();
                relay.inspectMessages((fromServer, message) -> {
                    // the top byte of the session id, so that the id names no session
                    if (!fromServer && (message[0] & 0xFF) == 0xFE && message[12] == SMB2_CREATE && armed.compareAndSet(true, false)) {
                        message[SESSION_ID_OFFSET + 7] ^= 0x40;
                        altered.set(true);
                    }
                });
                final String url = relayed(relay, file);
                assertTrue(new SmbFile(url, context).exists());

                armed.set(true);
                assertEquals("contents".length(), new SmbFile(url, context).length());

                assertTrue(altered.get(), "no request was sent with another session id");
                assertTrue(relay.acceptedConnections() > 1, "the client did not reconnect");
            } finally {
                deleteAll(dir);
            }
        }
    }

    @Test
    @DisplayName("a delete whose reply is followed by the end of the connection is not sent again")
    void answeredDeleteIsNotSentAgain() throws Exception {
        // a signed SMB 2.0.2 delete goes out as two requests (#183): cut between them, it is sent again and
        // reports a file that is already gone as not found
        assumeFalse(server().pinnedDialect() == DialectVersion.SMB202, "the delete is not answered by one reply");
        final CIFSContext context = server().context();
        try (SmbFile dir = createWorkDir(context, server().share())) {
            try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
                // often enough for the connection to end before the caller has started waiting for the reply
                for (int i = 0; i < DELETES; i++) {
                    try (SmbFile file = writeFile(dir, "delete-" + i + ".txt", "x")) {
                        final SmbFile through = new SmbFile(relayed(relay, file), context);
                        assertTrue(through.exists());

                        relay.closeAfterNextReply();
                        through.delete();

                        assertFalse(new SmbFile(file.getURL().toString(), context).exists(), "delete " + i);
                    }
                }
                // one connection for each delete: all were cut, and none was needed to send a delete again
                assertEquals(DELETES, relay.acceptedConnections());
            } finally {
                deleteAll(dir);
            }
        }
    }

    @Test
    @RequiresDialect(DialectVersion.SMB202) // credits are an SMB2 matter
    @DisplayName("requests waiting for a credit when the connection is lost are sent on the next one")
    void requestsWaitingForACreditSurviveALostConnection() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.responseTimeout", "60000");
        final CIFSContext context = server().context(props);
        final ExecutorService threads = Executors.newFixedThreadPool(WAITING_REQUESTS);
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
            try (SmbFile share = new SmbFile(url, context)) {
                assertTrue(share.exists());
            }
            relay.holdReplies();
            final List<Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < WAITING_REQUESTS; i++) {
                final String missing = url + "no-such-file-" + i;
                results.add(threads.submit(() -> {
                    try (SmbFile file = new SmbFile(missing, context)) {
                        return file.exists();
                    }
                }));
            }
            // nothing tells that they all wait; with the replies held, those past the credits granted do
            Thread.sleep(2000);
            relay.dropConnections();
            relay.releaseReplies();
            for (final Future<Boolean> result : results) {
                // well within the response timeout, which is what a request left waiting would take
                assertFalse(result.get(30, TimeUnit.SECONDS));
            }
        } finally {
            threads.shutdownNow();
        }
    }

    @Test
    @DisplayName("a connection that timed out does not spoil the next one")
    void connectTimeoutIsFollowedByAWorkingConnection() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.responseTimeout", "2000");
        props.setProperty("jcifs.client.connTimeout", "2000");
        final CIFSContext context = server().context(props);
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
            relay.holdReplies();
            assertThrows(SmbException.class, () -> new SmbFile(url, context).exists());
            relay.releaseReplies();

            assertTrue(new SmbFile(url, context).exists());
        }
    }

    private static String relayed(final TcpRelay relay, final SmbFile file) {
        return "smb://" + relay.host() + ":" + relay.port() + file.getURL().getPath();
    }

    private static void deleteAll(final SmbFile dir) throws Exception {
        for (final SmbFile child : dir.listFiles()) {
            child.delete();
        }
        dir.delete();
    }
}
