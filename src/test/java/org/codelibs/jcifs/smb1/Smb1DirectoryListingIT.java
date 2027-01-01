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
import java.nio.charset.StandardCharsets;
import java.io.OutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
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
import org.junit.jupiter.params.provider.CsvSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * Directory listings over SMB1.
 *
 * <p>
 * The rest of the suite does not speak SMB1, so this class starts its own server from the same image. It lives in this
 * package next to the legacy classes it also covers.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
class Smb1DirectoryListingIT extends AbstractSmbIT {

    private static final int FILE_COUNT = 120;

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
                replace(replace(base, "server min protocol = SMB2_02", "server min protocol = NT1"), "server max protocol = SMB3_11",
                        "server max protocol = NT1\n   ntlm auth = ntlmv1-permitted"),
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
    @DisplayName("a file the legacy client has open for writing can be written after the connection was lost")
    void legacyRandomAccessFileWritesAfterAReconnect() throws Exception {
        final String url = directoryUrl();
        createFiles(url, 0, 0);
        final SmbFile written = new SmbFile(url + "written.txt", new NtlmPasswordAuthentication("", server().user(), server().password()));
        final SmbRandomAccessFile file = new SmbRandomAccessFile(written, "rw");
        file.write("before".getBytes(StandardCharsets.UTF_8));

        written.tree.session.transport.disconnect(true);

        file.write(" and after".getBytes(StandardCharsets.UTF_8));
        written.tree.session.transport.disconnect(true);
        file.setLength(16);
        written.tree.session.transport.disconnect(true);
        final byte[] read = new byte[16];
        file.seek(0);
        file.readFully(read);
        file.close();
        assertEquals("before and after", new String(read, StandardCharsets.UTF_8));
    }

    @ParameterizedTest
    @CsvSource({ "jcifs.client.listSize, 2048", "jcifs.client.listSize, 65636", "jcifs.client.listCount, 1",
            "jcifs.client.listCount, 65536" })
    @DisplayName("a listing returns every entry whatever the list size and count")
    void listingReturnsEveryEntry(final String key, final String value) throws Exception {
        final String url = directoryUrl();
        final String[] names = createFiles(url, FILE_COUNT, 12);
        final Properties props = smb1Properties();
        props.setProperty(key, value);
        try (org.codelibs.jcifs.smb.impl.SmbFile dir = new org.codelibs.jcifs.smb.impl.SmbFile(url, server().context(props))) {
            final String[] listed = dir.list();
            Arrays.sort(listed);
            assertArrayEquals(names, listed);
        }
    }

    @Test
    @DisplayName("a name filter finds an entry that only a late reply holds")
    void nameFilterFindsEntryInLateReply() throws Exception {
        final String url = directoryUrl();
        createFiles(url, FILE_COUNT, 12);
        final Properties props = smb1Properties();
        props.setProperty("jcifs.client.listCount", "10");
        try (org.codelibs.jcifs.smb.impl.SmbFile dir = new org.codelibs.jcifs.smb.impl.SmbFile(url, server().context(props))) {
            final String[] all = dir.list();
            final String last = all[all.length - 1];

            assertArrayEquals(new String[] { last }, dir.list((parent, name) -> name.equals(last)));
        }
    }

    /**
     * With its default list size the legacy client asked for as much data as its receive buffer holds, leaving no room
     * for the parameters in front of it.
     */
    @Test
    @DisplayName("the legacy client lists a directory whose entries fill a whole reply")
    void legacyListingThatFillsAReply() throws Exception {
        final String url = directoryUrl();
        // Samba describes a name of n characters in 94 + 2n bytes, padded to 4. With "." and ".." these come to
        // 196 + 162 * 400 + 532 = 65528 bytes in whatever order they are returned.
        createFiles(url, 162, 153);
        createFiles(url, 1, 219);

        final SmbFile dir = new SmbFile(url, new NtlmPasswordAuthentication("", server().user(), server().password()));

        assertEquals(163, dir.list().length);
    }

    @Test
    @DisplayName("the legacy client's delete() does not reach through a link to a folder of a share")
    void legacyDeleteDoesNotReachThroughALink() throws Exception {
        final CIFSContext context = server().context(smb1Properties());
        final String server = "smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/";
        final String folder = server + server().share() + "/guarded/";
        try (org.codelibs.jcifs.smb.impl.SmbFile dir = new org.codelibs.jcifs.smb.impl.SmbFile(folder, context)) {
            if (!dir.exists()) {
                dir.mkdir();
            }
        }
        final String kept = folder + "kept-" + UUID.randomUUID() + ".txt";
        try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(kept, context)) {
            file.createNewFile();
        }

        // the "sublink" link of the namespace leads to that folder
        final SmbFile link = new SmbFile(server + "dfs/sublink/", new NtlmPasswordAuthentication("", server().user(), server().password()));
        assertThrows(SmbException.class, link::delete);

        try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(kept, context)) {
            assertTrue(file.exists(), "delete() on the link removed what is behind it");
        }
    }

    @Test
    @DisplayName("the legacy client lists the shares of a server on the port of its URL")
    void legacySharesAreListedOnThePortOfTheUrl() throws Exception {
        final SmbFile server = new SmbFile("smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/",
                new NtlmPasswordAuthentication("", server().user(), server().password()));

        final List<String> shares = Arrays.asList(server.list());

        // RAP, which a failed RPC listing falls back to, leaves out names this long
        assertTrue(shares.contains("share-encrypted"), shares.toString());
    }

    /** A path sent share-relative but marked as a DFS path loses its first two names on the way. */
    @Test
    @DisplayName("the legacy client reads and writes the named file below a link, not one near the root of the target")
    void legacyRequestsBelowALinkReachTheNamedFile() throws Exception {
        final CIFSContext context = server().context(smb1Properties());
        final String server = "smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/";
        final String share = server + server().share() + "/";
        final String name = "file-" + UUID.randomUUID() + ".txt";
        final String folder = "dir-" + UUID.randomUUID() + "/";
        for (final String dir : new String[] { folder, folder + "sub/" }) {
            try (org.codelibs.jcifs.smb.impl.SmbFile made = new org.codelibs.jcifs.smb.impl.SmbFile(share + dir, context)) {
                made.mkdir();
            }
        }
        write(share + name, "at the root", context);
        write(share + folder + "sub/" + name, "below", context);
        final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", server().user(), server().password());
        // the "link" link of the namespace leads to the share
        final String viaLink = server + "dfs/link/" + folder + "sub/" + name;

        try (InputStream in = new SmbFile(viaLink, auth).getInputStream()) {
            assertEquals("below", new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
        try (OutputStream out = new SmbFile(viaLink, auth).getOutputStream()) {
            out.write("written".getBytes(StandardCharsets.UTF_8));
        }

        assertEquals("at the root", read(share + name, context));
        assertEquals("written", read(share + folder + "sub/" + name, context));
        // "interlink" leads to another namespace, whose own "link" leads to the same share
        try (InputStream in = new SmbFile(server + "dfs/interlink/link/" + folder + "sub/" + name, auth).getInputStream()) {
            assertEquals("written", new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @Test
    @DisplayName("the legacy client's listed entries are the files named, also for \".#\" and \"..#\" names")
    void legacyListedNamesWithDotsAndHashAreThemselves() throws Exception {
        final CIFSContext context = server().context(smb1Properties());
        final String url = directoryUrl();
        try (org.codelibs.jcifs.smb.impl.SmbFile dir = new org.codelibs.jcifs.smb.impl.SmbFile(url, context)) {
            dir.mkdir();
        }
        final String[] names = { ".#lock.txt", "..#up.txt" };
        for (final String name : names) {
            try (org.codelibs.jcifs.smb.impl.SmbFile dir = new org.codelibs.jcifs.smb.impl.SmbFile(url, context);
                    org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(dir, name);
                    OutputStream out = file.getOutputStream()) {
                out.write(name.getBytes(StandardCharsets.UTF_8));
            }
        }
        final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", server().user(), server().password());

        final SmbFile[] listed = new SmbFile(url, auth).listFiles();

        assertEquals(names.length, listed.length);
        for (final SmbFile entry : listed) {
            try (InputStream in = entry.getInputStream()) {
                assertEquals(entry.getName(), new String(in.readAllBytes(), StandardCharsets.UTF_8), entry.getPath());
            }
            // and the entry's URL, kept as text, leads to it again
            try (InputStream in = new SmbFile(entry.getPath(), auth).getInputStream()) {
                assertEquals(entry.getName(), new String(in.readAllBytes(), StandardCharsets.UTF_8), entry.getPath());
            }
        }
    }

    private static void write(final String url, final String contents, final CIFSContext context) throws Exception {
        try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(url, context);
                OutputStream out = file.getOutputStream()) {
            out.write(contents.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static String read(final String url, final CIFSContext context) throws Exception {
        try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(url, context);
                InputStream in = file.getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static String directoryUrl() {
        return "smb://" + samba.getHost() + ":" + samba.getMappedPort(445) + "/" + server().share() + "/it-" + UUID.randomUUID() + "/";
    }

    /** @return the names created, in order */
    private static String[] createFiles(final String url, final int count, final int nameLength) throws Exception {
        final CIFSContext context = server().context(smb1Properties());
        final String[] names = new String[count];
        try (org.codelibs.jcifs.smb.impl.SmbFile dir = new org.codelibs.jcifs.smb.impl.SmbFile(url, context)) {
            if (!dir.exists()) {
                dir.mkdir();
            }
            for (int i = 0; i < count; i++) {
                final String prefix = String.format("%03d-%03d-", nameLength, i);
                names[i] = prefix + "x".repeat(nameLength - prefix.length());
                try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(dir, names[i])) {
                    file.createNewFile();
                }
            }
        }
        return names;
    }

    private static Properties smb1Properties() {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", "SMB1");
        props.setProperty("jcifs.client.maxVersion", "SMB1");
        props.setProperty("jcifs.client.responseTimeout", "10000");
        return props;
    }
}
