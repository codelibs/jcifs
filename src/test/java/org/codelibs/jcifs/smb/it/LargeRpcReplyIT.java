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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.codelibs.jcifs.smb.ACE;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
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
 * RPC answers too large for one message: a server with several hundred shares, and a file with hundreds of entries in
 * its ACL. The share that stores those ACLs also keeps what POSIX mode bits cannot express, such as a deny entry.
 */
// the server started here does not speak SMB1
@RequiresDialect(DialectVersion.SMB202)
@RequiresBackend(SmbBackend.SAMBA)
class LargeRpcReplyIT extends AbstractSmbIT {

    private static final int SHARES = 600;

    private static final int ENTRIES = 500;

    private static GenericContainer<?> samba;

    @BeforeAll
    static void startServer() throws IOException {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the server");
            Assumptions.abort("no Docker daemon is available to start the server");
        }
        final Path context = Path.of("build_helpers", "samba");
        final StringBuilder conf = new StringBuilder(Files.readString(context.resolve("smb.conf")));
        // an ACL kept beside the file holds any SID, mapped to an account or not, and as many as wanted
        conf.append("\n[acl]\n   path = /srv/share\n   read only = no\n   vfs objects = acl_xattr xattr_tdb\n"
                + "   acl_xattr:ignore system acls = yes\n   xattr_tdb:file = /tmp/acl.tdb\n");
        for (int i = 0; i < SHARES; i++) {
            conf.append("\n[").append(shareName(i)).append("]\n   path = /srv/share\n   comment = one of many shares, number ").append(i);
        }
        samba = new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withCopyToContainer(Transferable.of(conf.toString()), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        samba.start();
    }

    @AfterAll
    static void stopServer() {
        if (samba != null) {
            samba.stop();
        }
    }

    @Test
    @DisplayName("every one of several hundred shares is listed")
    void everyShareIsListed() throws Exception {
        final CIFSContext context = server().context();
        try (SmbFile server = new SmbFile(url(""), context)) {
            final Set<String> listed = Arrays.stream(server.list()).collect(Collectors.toSet());
            final Set<String> expected = IntStream.range(0, SHARES).mapToObj(i -> shareName(i) + "/").collect(Collectors.toSet());
            final Set<String> missing = expected.stream()
                    .filter(name -> !listed.contains(name) && !listed.contains(name.substring(0, name.length() - 1)))
                    .collect(Collectors.toSet());
            assertTrue(missing.isEmpty(), () -> missing.size() + " shares are missing, " + listed.size() + " listed");
        } finally {
            context.close();
        }
    }

    @Test
    @DisplayName("an ACL with hundreds of entries is read in full")
    void largeAclIsReadInFull() throws Exception {
        final CIFSContext context = server().context();
        final String name = "large-acl.txt";
        try (SmbFile file = new SmbFile(url("acl/" + name), context)) {
            file.createNewFile();
            final String entries = IntStream.range(0, ENTRIES)
                    .mapToObj(i -> "ACL:S-1-5-21-100-200-300-" + (5000 + i) + ":ALLOWED/0x0/READ")
                    .collect(Collectors.joining(","));
            setAcl(name, "ACL:S-1-1-0:ALLOWED/0x0/FULL," + entries);

            final ACE[] plain = file.getSecurity(false);
            assertEquals(ENTRIES + 1, plain.length);
            final ACE[] resolved = file.getSecurity(true);
            assertEquals(ENTRIES + 1, resolved.length);
            assertEquals("S-1-5-21-100-200-300-" + (5000 + ENTRIES - 1), resolved[ENTRIES].getSID().toString());
            file.delete();
        } finally {
            context.close();
        }
    }

    @Test
    @DisplayName("an explicit deny is reported as a deny entry naming the account")
    void explicitDenyIsReported() throws Exception {
        final CIFSContext context = server().context();
        final String name = "denied.txt";
        try (SmbFile file = new SmbFile(url("acl/" + name), context)) {
            file.createNewFile();
            // FILE_READ_DATA only, as the Windows fixture denies it
            setAcl(name, "ACL:" + server().user() + ":DENIED/0x0/0x1,ACL:S-1-1-0:ALLOWED/0x0/FULL");

            final ACE[] aces = file.getSecurity(true);
            assertTrue(
                    Arrays.stream(aces)
                            .anyMatch(ace -> !ace.isAllow() && server().user().equalsIgnoreCase(ace.getSID().getAccountName())
                                    && (ace.getAccessMask() & ACE.FILE_READ_DATA) != 0),
                    "no deny entry names " + server().user() + " and read access: " + Arrays.toString(aces));
        } finally {
            context.close();
        }
    }

    private static void setAcl(final String name, final String entries) throws Exception {
        final var result = samba.execInContainer("smbcacls", "//127.0.0.1/acl", name, "-U", server().user() + "%" + server().password(),
                "-S", entries);
        assertEquals(0, result.getExitCode(), () -> result.getStdout() + result.getStderr());
    }

    private static String shareName(final int i) {
        return String.format("many-shares-with-a-long-name-%04d", i);
    }

    private static String url(final String path) {
        return "smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/" + path;
    }
}
