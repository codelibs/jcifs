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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Requests that go to the server in parts, as they do when it grants too few credits for the whole, and lose the
 * connection between one part and the next. Here the configuration keeps the parts apart instead.
 */
@RequiresDialect(DialectVersion.SMB202)
class SplitRequestReconnectIT extends AbstractSmbIT {

    private static final int SMB2_QUERY_DIRECTORY = 0x0e;

    private static final int SMB2_SET_INFO = 0x11;

    private SmbFile workDir;

    @BeforeEach
    void createFile() throws Exception {
        this.workDir = createWorkDir(server().context(), server().share());
        writeFile(this.workDir, "file.txt", "content").close();
    }

    @AfterEach
    void removeFile() {
        deleteQuietly(this.workDir);
    }

    private interface Operation {
        void run(SmbFile directory, SmbFile file) throws Exception;
    }

    /** Runs an operation on the file through a connection that is dropped as the given command is on its way. */
    private void cutAt(final int command, final Operation operation) throws Exception {
        final Properties properties = new Properties();
        properties.setProperty("jcifs.client.disallowCompound", "Smb2SessionSetupRequest,Smb2TreeConnectRequest,Smb2CreateRequest");
        final CIFSContext context = server().context(properties);

        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final AtomicBoolean armed = new AtomicBoolean();
            relay.inspectMessages((fromServer, message) -> {
                if (!fromServer && (message[0] & 0xFF) == 0xFE && message[12] == command && armed.compareAndSet(true, false)) {
                    relay.dropConnections();
                }
            });
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/" + this.workDir.getName();
            try (SmbFile directory = new SmbFile(url, context); SmbFile file = new SmbFile(directory, "file.txt")) {
                assertTrue(file.exists());
                armed.set(true);
                operation.run(directory, file);
                assertFalse(armed.get(), "the second part should have been cut off");
            }
        }
    }

    @Test
    @DisplayName("a rename cut off between its parts is done in full when it is sent again")
    void renameIsDone() throws Exception {
        cutAt(SMB2_SET_INFO, (directory, file) -> file.renameTo(new SmbFile(directory, "renamed.txt")));

        try (SmbFile renamed = new SmbFile(this.workDir, "renamed.txt"); SmbFile file = new SmbFile(this.workDir, "file.txt")) {
            assertTrue(renamed.exists());
            assertFalse(file.exists());
        }
    }

    @Test
    @DisplayName("a change of time cut off between its parts is made in full when it is sent again")
    void timeIsSet() throws Exception {
        final long time = 1_000_000_000_000L;

        cutAt(SMB2_SET_INFO, (directory, file) -> file.setLastModified(time));

        try (SmbFile file = new SmbFile(this.workDir, "file.txt")) {
            assertEquals(time, file.lastModified());
        }
    }

    @Test
    @DisplayName("a listing cut off between its parts is read in full when it is asked for again")
    void directoryIsListed() throws Exception {
        cutAt(SMB2_QUERY_DIRECTORY, (directory, file) -> assertArrayEquals(new String[] { "file.txt" }, directory.list()));
    }
}
