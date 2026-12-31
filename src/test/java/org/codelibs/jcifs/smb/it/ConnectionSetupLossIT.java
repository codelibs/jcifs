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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;

import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.DisplayName;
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
    @DisplayName("a connection lost while it is set up does not leave the caller waiting out the timeout")
    void lossDuringSetupIsNoticedAtOnce(final int command) throws Exception {
        final Properties properties = new Properties();
        properties.setProperty("jcifs.client.responseTimeout", Integer.toString(RESPONSE_TIMEOUT_MILLIS));

        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final AtomicBoolean armed = new AtomicBoolean(true);
            relay.inspectMessages((fromServer, message) -> {
                if (!fromServer && (message[0] & 0xFF) == 0xFE && message[12] == command && armed.compareAndSet(true, false)) {
                    relay.dropConnections();
                }
            });
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";

            final long start = System.nanoTime();
            try (SmbFile share = new SmbFile(url, server().context(properties))) {
                share.exists();
            } catch (final SmbException e) {
                // failing is as good as connecting again; taking the whole timeout to do either is not
            }
            final long elapsed = (System.nanoTime() - start) / 1_000_000;

            assertFalse(armed.get(), "the request should have been cut off");
            assertTrue(elapsed < RESPONSE_TIMEOUT_MILLIS / 2, "took " + elapsed + " ms");
        }
    }
}
