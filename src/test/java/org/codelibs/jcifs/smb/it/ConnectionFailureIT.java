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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Connections that fail while they are being set up.
 *
 * <p>
 * A long-running client meets servers that do not answer, or go away half way through a handshake. Each time the
 * call has to fail, the socket has to be closed, and the same context has to work once the server is back.
 * </p>
 */
class ConnectionFailureIT extends AbstractSmbIT {

    private static final int TIMEOUT_MILLIS = 2000;

    private static final int ROUNDS = 3;

    private static final String CONTENT = "still there";

    private SmbFile workDir;

    private String path;

    @BeforeEach
    void createFile() throws Exception {
        this.workDir = createWorkDir(server().context(), server().share());
        writeFile(this.workDir, "kept.txt", CONTENT);
        this.path = "/" + server().share() + "/" + this.workDir.getName() + "kept.txt";
    }

    @AfterEach
    void removeWorkDir() {
        deleteQuietly(this.workDir);
    }

    @Test
    @DisplayName("a server that never answers fails the call, and the socket is closed")
    void unansweredNegotiationClosesItsSocket() throws Exception {
        final CIFSContext context = impatientContext();
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            for (int round = 0; round < ROUNDS; round++) {
                relay.holdReplies();
                assertThrows(IOException.class, () -> length(relay, context), "round " + round);
                await(() -> relay.openConnections() == 0, "the client kept the socket of round " + round + " open");
                relay.releaseReplies();
            }

            assertEquals(CONTENT.length(), length(relay, context));
        } finally {
            context.close();
        }
    }

    @Test
    @DisplayName("a connection closed before the server has answered fails the call, and the next one works")
    void connectionClosedDuringNegotiationIsFollowedByAWorkingOne() throws Exception {
        final CIFSContext context = server().context();
        final ExecutorService executor = Executors.newSingleThreadExecutor();
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            for (int round = 0; round < ROUNDS; round++) {
                final int before = relay.acceptedConnections();
                relay.holdReplies();
                final Future<Long> call = executor.submit(() -> length(relay, context));
                await(() -> relay.acceptedConnections() > before, "the client never connected");
                relay.dropConnections();
                relay.releaseReplies();

                final ExecutionException failure = assertThrows(ExecutionException.class, () -> call.get(20, TimeUnit.SECONDS));
                assertTrue(failure.getCause() instanceof IOException, () -> "round failed with " + failure.getCause());
            }

            assertEquals(CONTENT.length(), length(relay, context));
        } finally {
            executor.shutdownNow();
            context.close();
        }
    }

    @Test
    @DisplayName("a connection closed right after negotiation leaves the context usable")
    void connectionClosedAfterNegotiationLeavesTheContextUsable() throws Exception {
        final CIFSContext context = impatientContext();
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.closeAfterNextReply();
            // the client may report the loss or connect again by itself, but must not hang or give up for good
            try {
                assertEquals(CONTENT.length(), length(relay, context));
            } catch (final IOException expected) {
                // the call that met the closed connection
            }

            assertEquals(CONTENT.length(), length(relay, context));
            assertTrue(relay.acceptedConnections() > 1, "the connection was never lost");
        } finally {
            context.close();
        }
    }

    @Test
    @DisplayName("a connection attempt that is interrupted leaves the context usable")
    void interruptedConnectionAttemptLeavesTheContextUsable() throws Exception {
        final CIFSContext context = server().context();
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.holdReplies();
            interruptWhileWaiting(() -> length(relay, context));
            relay.releaseReplies();

            assertEquals(CONTENT.length(), length(relay, context));
        } finally {
            context.close();
        }
    }

    private long length(final TcpRelay relay, final CIFSContext context) throws IOException {
        try (SmbFile file = new SmbFile("smb://" + relay.host() + ":" + relay.port() + this.path, context)) {
            return file.length();
        }
    }

    private static CIFSContext impatientContext() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.connTimeout", String.valueOf(TIMEOUT_MILLIS));
        props.setProperty("jcifs.client.responseTimeout", String.valueOf(TIMEOUT_MILLIS));
        return server().context(props);
    }

    private static void await(final BooleanSupplier condition, final String message) throws InterruptedException {
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, message);
            Thread.sleep(10);
        }
    }
}
