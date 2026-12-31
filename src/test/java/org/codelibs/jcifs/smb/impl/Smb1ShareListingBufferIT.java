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
package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.it.AbstractSmbIT;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * The SMB1 share listing transaction with a transaction buffer of more than 64 KiB.
 *
 * <p>
 * A listing uses it only when the RPC over {@code IPC$} fails, which it does not against Samba, so this sends the
 * transaction itself. The rest of the suite does not speak SMB1, so this class starts its own server from the same
 * image.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
class Smb1ShareListingBufferIT extends AbstractSmbIT {

    private static GenericContainer<?> samba;

    @BeforeAll
    static void startServer() throws IOException {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the SMB1 server");
            Assumptions.abort("no Docker daemon is available to start the SMB1 server");
        }
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        final String conf = replace(replace(base, "server min protocol = SMB2_02", "server min protocol = NT1"),
                "server max protocol = SMB3_11", "server max protocol = NT1");
        samba = new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withCopyToContainer(Transferable.of(conf), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        samba.start();
    }

    private static String replace(final String text, final String from, final String to) {
        assertTrue(text.contains(from), "smb.conf no longer contains: " + from);
        return text.replace(from, to);
    }

    @AfterAll
    static void stopServer() {
        if (samba != null) {
            samba.stop();
        }
    }

    @Test
    @DisplayName("the shares are listed with a transaction buffer of 66560")
    void sharesAreListedWithALargeTransactionBuffer() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", "SMB1");
        props.setProperty("jcifs.client.maxVersion", "SMB1");
        // 65536 once the two deductions of 512 are taken off, whose low 16 bits are all zero
        props.setProperty("jcifs.client.transaction_buf_size", "66560");
        final CIFSContext context = server().context(props);

        final String url = "smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/";
        try (SmbFile root = new SmbFile(url, context);
                SmbTreeHandleImpl th =
                        SmbTreeConnection.create(context).connectHost(root.fileLocator, root.fileLocator.getServerWithDfs())) {
            final Set<String> shares =
                    Arrays.stream(SmbEnumerationUtil.doNetShareEnum(th)).map(FileEntry::getName).collect(Collectors.toSet());

            assertTrue(shares.contains(server().share()), "the plain share should be listed, got " + shares);
        }
    }
}
