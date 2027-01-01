/*
 * © 2026 CodeLibs, Inc.
 *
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
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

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
 * Connections over the NetBIOS session service, which both clients use when a URL names port 139.
 */
class NetbiosSessionIT extends AbstractSmbIT {

    private static final String CONTENTS = "written over port 139";

    private static GenericContainer<?> samba;

    private static String address;

    @BeforeAll
    static void startServer() throws IOException {
        if (server().backend() == SmbBackend.WINDOWS) {
            address = server().host() + ":139";
            return;
        }
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the server");
            Assumptions.abort("no Docker daemon is available to start the server");
        }
        final Path context = Path.of("build_helpers", "samba");
        // SMB1 for the legacy client
        final String conf = Files.readString(context.resolve("smb.conf"))
                .replace("server min protocol = SMB2_02", "server min protocol = NT1\n   ntlm auth = ntlmv1-permitted");
        final GenericContainer<?> candidate =
                new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                        .withExposedPorts(139)
                        .withCopyToContainer(Transferable.of(conf), "/etc/samba/smb.conf")
                        .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        // the clients speak NetBIOS to port 139 only, so it cannot be a mapped one
        candidate.setPortBindings(List.of("139:139"));
        try {
            candidate.start();
        } catch (final RuntimeException e) {
            candidate.stop();
            // a developer machine that shares files holds the port, a CI runner does not
            if (System.getenv("GITHUB_ACTIONS") != null) {
                throw e;
            }
            Assumptions.abort("port 139 is not available: " + e.getMessage());
        }
        samba = candidate;
        address = samba.getHost() + ":139";
    }

    @AfterAll
    static void stopServer() {
        if (samba != null) {
            samba.stop();
            samba = null;
        }
    }

    @Test
    @DisplayName("a file is written, read and deleted over port 139")
    void roundTripOverPort139() throws Exception {
        final CIFSContext context = server().context();
        final String url = "smb://" + address + "/" + server().share() + "/netbios-" + UUID.randomUUID() + ".txt";

        try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(url, context)) {
            try (OutputStream out = file.getOutputStream()) {
                out.write(CONTENTS.getBytes(StandardCharsets.UTF_8));
            }
            try (InputStream in = file.getInputStream()) {
                assertEquals(CONTENTS, new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
            file.delete();
        }
    }

    @Test
    @RequiresBackend(SmbBackend.SAMBA) // the Windows server of CI takes no SMB1
    @DisplayName("the legacy client does the same")
    void legacyRoundTripOverPort139() throws Exception {
        LegacySambaIT.runClientAt(address, Client.class, LegacySambaIT.DEFAULTS, List.of());
    }

    /** The legacy client. */
    public static final class Client {

        /**
         * @param args server, share, user and password
         */
        public static void main(final String[] args) {
            try {
                final SmbFile file = new SmbFile("smb1://" + args[0] + "/" + args[1] + "/netbios-" + UUID.randomUUID() + ".txt",
                        new NtlmPasswordAuthentication("", args[2], args[3]));
                try (OutputStream out = new SmbFileOutputStream(file)) {
                    out.write(CONTENTS.getBytes(StandardCharsets.UTF_8));
                }
                try (InputStream in = new SmbFileInputStream(file)) {
                    assertEquals(CONTENTS, new String(in.readAllBytes(), StandardCharsets.UTF_8));
                }
                file.delete();
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }
    }
}
