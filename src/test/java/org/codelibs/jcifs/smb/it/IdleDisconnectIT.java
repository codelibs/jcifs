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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.impl.SmbRandomAccessFile;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A client that has been idle for longer than its socket timeout.
 *
 * <p>
 * The client then leaves the server by itself, and the next request has to connect and sign in again, without the
 * caller noticing. A file held open keeps its connection.
 * </p>
 */
class IdleDisconnectIT extends AbstractSmbIT {

    private static final int IDLE_TIMEOUT_MILLIS = 2000;

    private static final byte[] CONTENT = "read across an idle spell".getBytes(StandardCharsets.UTF_8);

    private SmbFile workDir;

    @AfterEach
    void removeWorkDir() {
        deleteQuietly(this.workDir);
    }

    @Test
    @DisplayName("an idle connection is closed, and the same objects work afterwards")
    void idleConnectionIsSetUpAgain() throws Exception {
        leaveAndReturn(new Properties(), server().share());
    }

    @Test
    @RequiresDialect(DialectVersion.SMB300)
    @DisplayName("the same holds on an encrypted share")
    void idleEncryptedConnectionIsSetUpAgain() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.encryptionEnabled", "true");
        leaveAndReturn(props, server().encryptedShare());
    }

    @Test
    @DisplayName("a file held open keeps its connection through an idle spell")
    void fileHeldOpenOverAnIdleSpellIsReadable() throws Exception {
        final CIFSContext context = idlingContext(new Properties());
        this.workDir = createWorkDir(server().context(), server().share());
        writeFile(this.workDir, "held.txt", new String(CONTENT, StandardCharsets.UTF_8));
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port());
                SmbFile file = new SmbFile(url(relay, server().share(), "held.txt"), context);
                SmbRandomAccessFile access = new SmbRandomAccessFile(file, "r")) {
            final byte[] read = new byte[CONTENT.length];
            access.readFully(read);

            Thread.sleep(3L * IDLE_TIMEOUT_MILLIS);
            assertEquals(1, relay.openConnections(), "the connection of an open file was closed");

            access.seek(0);
            access.readFully(read);
            assertArrayEquals(CONTENT, read);
            assertEquals(1, relay.acceptedConnections());
        } finally {
            context.close();
        }
    }

    private void leaveAndReturn(final Properties props, final String share) throws Exception {
        final CIFSContext context = idlingContext(props);
        this.workDir = createWorkDir(server().context(props), share);
        writeFile(this.workDir, "kept.txt", new String(CONTENT, StandardCharsets.UTF_8));
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port());
                SmbFile file = new SmbFile(url(relay, share, "kept.txt"), context)) {
            for (int spell = 1; spell <= 2; spell++) {
                try (var in = file.getInputStream()) {
                    assertArrayEquals(CONTENT, in.readAllBytes());
                }
                assertEquals(spell, relay.acceptedConnections());
                assertTrue(file.getSecurity().length > 0);

                final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
                while (relay.openConnections() > 0) {
                    assertTrue(System.nanoTime() < deadline, "the idle connection was never closed");
                    Thread.sleep(50);
                }
            }

            assertEquals(CONTENT.length, file.length());
        } finally {
            context.close();
        }
    }

    private String url(final TcpRelay relay, final String share, final String name) {
        return "smb://" + relay.host() + ":" + relay.port() + "/" + share + "/" + this.workDir.getName() + name;
    }

    private static CIFSContext idlingContext(final Properties base) throws Exception {
        final Properties props = new Properties();
        props.putAll(base);
        props.setProperty("jcifs.client.soTimeout", String.valueOf(IDLE_TIMEOUT_MILLIS));
        return server().context(props);
    }
}
