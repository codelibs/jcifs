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

import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;

import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A connection lost while it is still being set up, before there is anything on it to read or write.
 */
@RequiresDialect(DialectVersion.SMB202)
class ConnectionSetupLossIT extends AbstractSmbIT {

    private static final int SMB2_SESSION_SETUP = 0x01;

    private static final int SMB2_TREE_CONNECT = 0x03;

    private static final int RESPONSE_TIMEOUT_MILLIS = 20_000;

    @ParameterizedTest(name = "at SMB2 command {0}")
    @ValueSource(ints = { SMB2_SESSION_SETUP, SMB2_TREE_CONNECT })
    @DisplayName("a connection lost while it is set up is made again, without waiting out the timeout")
    void lossDuringSetupIsMadeAgain(final int command) throws Exception {
        final Properties properties = new Properties();
        properties.setProperty("jcifs.client.responseTimeout", Integer.toString(RESPONSE_TIMEOUT_MILLIS));

        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final AtomicBoolean armed = new AtomicBoolean(true);
            relay.inspectMessages((fromServer, message) -> {
                if (!fromServer && isCommand(message, command) && armed.compareAndSet(true, false)) {
                    relay.dropConnections();
                }
            });
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";

            final long start = System.nanoTime();
            try (SmbFile share = new SmbFile(url, server().context(properties))) {
                assertTrue(share.exists());
            }
            final long elapsed = (System.nanoTime() - start) / 1_000_000;

            assertFalse(armed.get(), "the request should have been cut off");
            assertTrue(elapsed < RESPONSE_TIMEOUT_MILLIS / 2, "took " + elapsed + " ms");
            assertEquals(2, relay.acceptedConnections());
        }
    }

    @Test
    @DisplayName("a connection that is lost again and again while it is set up fails the call")
    void repeatedLossDuringSetupFails() throws Exception {
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.inspectMessages((fromServer, message) -> {
                if (!fromServer && isCommand(message, SMB2_TREE_CONNECT)) {
                    relay.dropConnections();
                }
            });
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";

            try (SmbFile share = new SmbFile(url, server().context(new Properties()))) {
                assertThrows(SmbException.class, share::exists);
            }
            assertEquals(2, relay.acceptedConnections(), "connected again once and no more");
        }
    }

    @Test
    @DisplayName("a tree connect that is not answered in time is not made again on another connection")
    void unansweredSetupIsNotMadeAgain() throws Exception {
        final Properties properties = new Properties();
        properties.setProperty("jcifs.client.responseTimeout", "3000");
        properties.setProperty("jcifs.client.soTimeout", "3000");

        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.inspectMessages((fromServer, message) -> {
                if (!fromServer && isCommand(message, SMB2_TREE_CONNECT)) {
                    relay.holdReplies();
                }
            });
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";

            try (SmbFile share = new SmbFile(url, server().context(properties))) {
                assertThrows(SmbException.class, share::exists);
            }
            assertEquals(1, relay.acceptedConnections());
        }
    }

    private static boolean isCommand(final byte[] message, final int command) {
        return (message[0] & 0xFF) == 0xFE && message[12] == command;
    }
}
