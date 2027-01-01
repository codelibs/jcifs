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
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Properties;
import java.util.Random;
import java.util.TreeMap;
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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * A server unlike the one the rest of the suite uses: it does not require signing, it speaks SMB1 as well, and it
 * reports names as they are stored, including ones Windows would not allow. Both the legacy classes and the current
 * ones are run against it.
 */
@RequiresBackend(SmbBackend.SAMBA)
class OptionalSigningServerIT extends AbstractSmbIT {

    private static GenericContainer<?> samba;

    private static final Properties SAVED = new Properties();

    @BeforeAll
    static void startServer() throws IOException {
        // The legacy classes read these once for the whole JVM, so set what the other SMB1 tests need, whichever runs
        // first
        try (ByteArrayOutputStream settings = new ByteArrayOutputStream()) {
            Config.store(settings, "saved");
            SAVED.load(new ByteArrayInputStream(settings.toByteArray()));
        }
        Config.setProperty("jcifs.lmCompatibility", "0");
        Config.setProperty("jcifs.client.useExtendedSecurity", "false");
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the SMB1 server");
            Assumptions.abort("no Docker daemon is available to start the SMB1 server");
        }
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        final String conf = replace(
                replace(base, "server min protocol = SMB2_02",
                        "server min protocol = NT1\n   ntlm auth = ntlmv1-permitted\n   mangled names = no"),
                "server signing = mandatory", "server signing = auto");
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
        Config.setProperties(SAVED);
    }

    @Test
    @DisplayName("the legacy readFully moves the file pointer by what it read")
    void legacyReadFullyMovesThePointerByWhatItRead() throws Exception {
        final byte[] content = content(200_000);
        final String url = write("read-fully.bin", content);

        final SmbRandomAccessFile file = new SmbRandomAccessFile(legacyFile(url), "r");
        try {
            final byte[] head = new byte[10];
            file.readFully(head);
            assertEquals(10, file.getFilePointer());
            file.readFully(head);
            assertArrayEquals(Arrays.copyOfRange(content, 10, 20), head, "the second read");

            // long enough to take several requests
            final byte[] all = new byte[content.length];
            file.seek(0);
            file.readFully(all);
            assertArrayEquals(content, all);
            assertEquals(content.length, file.getFilePointer());
        } finally {
            file.close();
        }
    }

    @Test
    @DisplayName("a legacy typed read fails when the file ends inside the value")
    void legacyTypedReadFailsWhenTheFileEndsInside() throws Exception {
        // a UTF string announced as 10 bytes long, of which 3 are there
        final String url = write("short.bin", new byte[] { 0, 10, 'a', 'b', 'c' });

        final SmbRandomAccessFile file = new SmbRandomAccessFile(legacyFile(url), "r");
        try {
            assertThrows(SmbException.class, file::readUTF);
            file.seek(3);
            assertThrows(SmbException.class, file::readInt);
        } finally {
            file.close();
        }
    }

    @Test
    @DisplayName("the legacy classes write and read modified UTF-8 in full")
    void legacyUtfStringsRoundTrip() throws Exception {
        final String url = write("utf.bin", new byte[0]);

        final SmbRandomAccessFile file = new SmbRandomAccessFile(legacyFile(url), "rw");
        try {
            // NUL takes two bytes, and the last character of each string more than one
            for (final String value : new String[] { "a\u0000\u00e9\u20ac", "caf\u00e9", "\u00a3\u20ac" }) {
                file.seek(0);
                file.setLength(0);
                file.writeUTF(value);
                file.seek(0);
                assertEquals(value, file.readUTF());
            }
            file.seek(0);
            file.setLength(0);
            file.writeUTF("a\u0000");
            assertEquals(2 + 3, file.length());
        } finally {
            file.close();
        }
    }

    @Test
    @DisplayName("a receive buffer of 1 MiB does not ask for more than an SMB1 reply can carry")
    void largeReceiveBufferReadsIntact() throws Exception {
        final byte[] content = content(300_000);
        final Properties props = smb1Properties();
        props.setProperty("jcifs.client.rcv_buf_size", Integer.toString(1 << 20));
        final String url = write("large-buffer.bin", content);

        try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(url, server().context(props))) {
            try (InputStream in = file.getInputStream()) {
                assertArrayEquals(content, in.readAllBytes());
            }
            try (org.codelibs.jcifs.smb.impl.SmbRandomAccessFile random = new org.codelibs.jcifs.smb.impl.SmbRandomAccessFile(file, "r")) {
                final byte[] read = new byte[content.length];
                random.readFully(read);
                assertArrayEquals(content, read);
            }
        }
    }

    @Test
    @DisplayName("the legacy classes look up an owner on the port of the URL")
    void legacyOwnerIsLookedUpOnThePortOfTheUrl() throws Exception {
        final String url = write("owned.txt", content(1));

        final SID owner = legacyFile(url).getOwnerUser();

        assertEquals(server().user(), owner.getAccountName());
    }

    @ParameterizedTest
    @ValueSource(strings = { "SMB1", "SMB202", "SMB311" })
    @DisplayName("a listing returns names that hold a colon")
    void listingReturnsNamesThatHoldAColon(final String dialect) throws Exception {
        final String directory = colonNames();
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", dialect);
        props.setProperty("jcifs.client.maxVersion", dialect);

        try (org.codelibs.jcifs.smb.impl.SmbFile dir = new org.codelibs.jcifs.smb.impl.SmbFile(directory, server().context(props))) {
            final Map<String, String> listed = new TreeMap<>();
            for (final org.codelibs.jcifs.smb.SmbResource child : dir.listFiles()) {
                try (child) {
                    listed.put(child.getName(), child.getLocator().getURL().getPath());
                }
            }
            final String parent = dir.getLocator().getURL().getPath();
            assertEquals(Map.of("a:b", parent + "a:b", "url:x", parent + "url:x"), listed);
        }
    }

    @Test
    @DisplayName("a legacy listing returns names that hold a colon")
    void legacyListingReturnsNamesThatHoldAColon() throws Exception {
        final SmbFile dir = legacyFile(colonNames());

        final SmbFile[] children = dir.listFiles();

        final Map<String, String> listed = new TreeMap<>();
        for (final SmbFile child : children) {
            listed.put(child.getName(), child.getPath());
        }
        assertEquals(Map.of("a:b", dir.getPath() + "a:b", "url:x", dir.getPath() + "url:x"), listed);
    }

    @ParameterizedTest
    @ValueSource(strings = { "SMB202", "SMB210" })
    @DisplayName("files can be used on a server that does not require signing")
    void filesCanBeUsedWithoutRequiredSigning(final String dialect) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", dialect);
        props.setProperty("jcifs.client.maxVersion", dialect);
        final byte[] content = content(200_000);
        final String directory =
                "smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/" + server().share() + "/it-" + UUID.randomUUID() + "/";
        try (org.codelibs.jcifs.smb.impl.SmbFile dir = new org.codelibs.jcifs.smb.impl.SmbFile(directory, server().context(props))) {
            dir.mkdir();
            try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(dir, "optional.bin")) {
                try (OutputStream out = file.getOutputStream()) {
                    out.write(content);
                }
                assertEquals(content.length, file.length());
                try (InputStream in = file.getInputStream()) {
                    assertArrayEquals(content, in.readAllBytes());
                }
                assertArrayEquals(new String[] { "optional.bin" }, dir.list());
                file.delete();
            }
            dir.delete();
        }
    }

    @Test
    @DisplayName("over SMB1, shares are listed and owners resolved with the default signing settings")
    void smb1ShareListAndSecurityWithDefaultSigning() throws Exception {
        final CIFSContext context = server().context(smb1Properties());
        final String url = write("secured.txt", content(1));

        try (org.codelibs.jcifs.smb.impl.SmbFile root =
                new org.codelibs.jcifs.smb.impl.SmbFile("smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/", context)) {
            assertTrue(Arrays.asList(root.list()).contains(server().share() + "/"));
        }
        try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(url, context)) {
            assertEquals(server().user(), file.getOwnerUser().getAccountName());
            assertTrue(file.getSecurity(true).length > 0);
        }
    }

    /** A new directory, made on the server, holding the files "a:b" and "url:x". */
    private static String colonNames() throws Exception {
        final String name = "colon-" + UUID.randomUUID();
        final String path = "/srv/" + server().share() + "/" + name;
        final ExecResult made = samba.execInContainer("sh", "-c",
                "mkdir " + path + " && touch " + path + "/a:b " + path + "/url:x && chmod -R 0777 " + path);
        assertEquals(0, made.getExitCode(), made.getStderr());
        return "smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/" + server().share() + "/" + name + "/";
    }

    private static byte[] content(final int length) {
        final byte[] content = new byte[length];
        new Random(42).nextBytes(content);
        return content;
    }

    /** Creates a file with the given content and returns its URL. */
    private static String write(final String name, final byte[] content) throws Exception {
        final String url = "smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/" + server().share() + "/it-" + UUID.randomUUID()
                + "-" + name;
        final CIFSContext context = server().context(smb1Properties());
        try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(url, context);
                OutputStream out = file.getOutputStream()) {
            out.write(content);
        }
        return url;
    }

    private static SmbFile legacyFile(final String url) throws IOException {
        return new SmbFile(url, new NtlmPasswordAuthentication("", server().user(), server().password()));
    }

    private static Properties smb1Properties() {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", "SMB1");
        props.setProperty("jcifs.client.maxVersion", "SMB1");
        props.setProperty("jcifs.client.responseTimeout", "10000");
        return props;
    }
}
