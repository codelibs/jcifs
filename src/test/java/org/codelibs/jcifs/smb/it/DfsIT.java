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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Properties;
import java.util.UUID;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CloseableIterator;
import org.codelibs.jcifs.smb.SmbResource;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresDfs;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * DFS namespace traversal.
 *
 * <p>
 * The namespace deliberately contains a pair of links whose names share a
 * prefix ({@code link} and {@code link-extra}). Unbounded prefix matching in the
 * referral code has been a recurring defect - #86 and #88 were both instances -
 * so the fixture keeps a permanent trap for it.
 * </p>
 */
@RequiresDfs
class DfsIT extends AbstractSmbIT {

    private SmbFile workDir;

    private SmbFile decoy;

    @AfterEach
    void removeFixtureFile() {
        deleteQuietly(this.workDir);
        deleteQuietly(this.decoy);
    }

    private String dfsPath(final String link) {
        return server().url(server().dfsRoot(), link + "/");
    }

    @Test
    @DisplayName("a namespace walked by listed URLs reaches a file behind a link")
    void namespaceWalkedByListedUrlsReachesALinkedFile() throws Exception {
        // How a crawler meets a namespace: it lists the root, queues each child's
        // URL as text, and opens the link again from that text alone.
        final CIFSContext context = server().context();
        final String linkUrl;
        try (SmbFile root = new SmbFile(server().url(server().dfsRoot()), context)) {
            linkUrl = listedUrl(root, "link/");
        }
        final String fileUrl;
        try (SmbFile link = new SmbFile(linkUrl, context)) {
            assertTrue(link.isDirectory(), "the link " + linkUrl + " should present its target share as a directory");
            fileUrl = listedUrl(link, "target.txt");
        }
        try (SmbFile file = new SmbFile(fileUrl, context); InputStream in = file.getInputStream()) {
            assertArrayEquals("target file contents\n".getBytes(StandardCharsets.UTF_8), in.readAllBytes(),
                    fileUrl + " should hold the target share's fixture file");
        }
    }

    // one page of the listing, and several
    @ParameterizedTest
    @ValueSource(ints = { 3, 40 })
    @DisplayName("the files listed in a directory behind a link can be used")
    void listedFilesBehindALinkCanBeUsed(final int count) throws Exception {
        final CIFSContext context = smallPageContext();
        final String dirName = directoryOfFiles(context, count);

        try (SmbFile viaDfs = new SmbFile(dfsPath("link") + dirName + "/", context)) {
            final SmbFile[] listed = viaDfs.listFiles();
            assertEquals(count, listed.length);
            for (final SmbFile file : listed) {
                try (SmbFile child = file; InputStream in = child.getInputStream()) {
                    assertArrayEquals(child.getName().getBytes(StandardCharsets.UTF_8), in.readAllBytes());
                }
            }
        }
    }

    @Test
    @DisplayName("opening another path through the link does not disturb a listing in progress")
    void openingAnotherPathLeavesAListingAlone() throws Exception {
        final CIFSContext context = smallPageContext();
        final String dirName = directoryOfFiles(context, 40);

        try (SmbFile viaDfs = new SmbFile(dfsPath("link") + dirName + "/", context);
                CloseableIterator<SmbResource> children = viaDfs.children()) {
            children.next().close();
            try (SmbFile other = new SmbFile(dfsPath("link") + "target.txt", context)) {
                assertTrue(other.exists());
            }
            int seen = 1;
            while (children.hasNext()) {
                children.next().close();
                seen++;
            }
            assertEquals(40, seen);
        }
    }

    // A path already on the target share must not be cut down as if it still began with a link. The directory names are
    // as long as the link's, so that cutting one off would leave the path of the decoy at the top of the share.

    @Test
    @DisplayName("a file read through a link is still the one read directly afterwards")
    void directPathIsNotShortenedAfterReadingThroughALink() throws Exception {
        final CIFSContext context = server().context();
        final String dirName = UUID.randomUUID().toString().substring(0, "link".length());
        final String fileName = fileAndDecoy(context, dirName);

        assertEquals("real", read(context, dfsPath("link") + dirName + "/" + fileName));
        for (int i = 0; i < 2; i++) {
            assertEquals("real", read(context, server().url(server().share(), dirName + "/" + fileName)));
        }
    }

    @Test
    @DisplayName("a listed file is not taken for another after it was opened through a second link")
    void listedFileIsNotShortenedAfterOpeningItThroughASecondLink() throws Exception {
        final CIFSContext context = server().context();
        final String dirName = UUID.randomUUID().toString().substring(0, "multi".length());
        final String fileName = fileAndDecoy(context, dirName);

        try (SmbFile viaDfs = new SmbFile(dfsPath("link") + dirName + "/", context)) {
            final SmbFile listed = viaDfs.listFiles()[0];
            assertEquals("real", read(context, dfsPath("multi") + dirName + "/" + fileName));
            try (InputStream in = listed.getInputStream()) {
                assertEquals("real", new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
            listed.delete();
        }

        try (SmbFile direct = new SmbFile(this.workDir, fileName)) {
            assertFalse(direct.exists(), "the listed file should be gone");
        }
        assertTrue(this.decoy.exists(), "the file at the top of the share must not be deleted in its place");
    }

    /** Creates a file in a directory of the link's target share, and another of the same name at the top of it. */
    private String fileAndDecoy(final CIFSContext context, final String dirName) throws Exception {
        final String fileName = "dfs-" + UUID.randomUUID() + ".txt";
        this.workDir = new SmbFile(server().url(server().share(), dirName + "/"), context);
        this.workDir.mkdir();
        writeFile(this.workDir, fileName, "real");
        this.decoy = new SmbFile(server().url(server().share(), fileName), context);
        try (OutputStream out = this.decoy.getOutputStream()) {
            out.write("decoy".getBytes(StandardCharsets.UTF_8));
        }
        return fileName;
    }

    private static String read(final CIFSContext context, final String url) throws Exception {
        try (SmbFile file = new SmbFile(url, context); InputStream in = file.getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private CIFSContext smallPageContext() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.listSize", "2048");
        return server().context(props);
    }

    /** Creates a directory on the link's target share, each file in it holding its own name. */
    private String directoryOfFiles(final CIFSContext context, final int count) throws Exception {
        final String dirName = "dfs-list-" + UUID.randomUUID();
        this.workDir = new SmbFile(server().url(server().share(), dirName + "/"), context);
        this.workDir.mkdir();
        for (int i = 0; i < count; i++) {
            writeFile(this.workDir, "entry-" + i + ".txt", "entry-" + i + ".txt");
        }
        return dirName;
    }

    private static String listedUrl(final SmbFile dir, final String name) throws Exception {
        final SmbFile[] children = dir.listFiles();
        return Arrays.stream(children)
                .filter(child -> name.equals(child.getName()))
                .findFirst()
                .map(child -> child.getURL().toExternalForm())
                .orElseThrow(() -> new AssertionError(
                        dir + " did not list " + name + ", it had " + Arrays.stream(children).map(SmbFile::getName).toList()));
    }

    @Test
    @DisplayName("a DFS link resolves to its target share")
    void linkResolvesToItsTarget() throws Exception {
        final CIFSContext context = server().context();
        final String fileName = "dfs-" + UUID.randomUUID() + ".txt";
        final String contents = "reached through the namespace";

        final SmbFile direct = new SmbFile(server().url(server().share(), fileName), context);
        try (OutputStream out = direct.getOutputStream()) {
            out.write(contents.getBytes(StandardCharsets.UTF_8));
        }
        this.workDir = direct;

        try (SmbFile viaDfs = new SmbFile(dfsPath("link") + fileName, context); InputStream in = viaDfs.getInputStream()) {
            assertArrayEquals(contents.getBytes(StandardCharsets.UTF_8), in.readAllBytes());
        }
    }

    @Test
    @DisplayName("a link whose name extends another link's name resolves to its own target")
    void linkWithAnOverlappingPrefixIsNotConfusedWithTheShorterOne() throws Exception {
        final CIFSContext context = server().context();
        final String fileName = "dfs-prefix-" + UUID.randomUUID() + ".txt";

        // The two links point at different shares on purpose, so a file placed in one target is the observable that
        // says which target a link reached. Checking only that both links resolve cannot see the defect this fixture
        // exists to catch: a referral that maps the whole "link-extra" component to "link"'s target reaches a real
        // share, so both links still exist. The narrower form, where "-extra" is left over and appended, was caught
        // before; this covers the form that was not.
        final SmbFile direct = new SmbFile(server().url(server().share(), fileName), context);
        direct.createNewFile();
        this.workDir = direct;

        try (SmbFile shorter = new SmbFile(dfsPath("link"), context); SmbFile longer = new SmbFile(dfsPath("link-extra"), context)) {
            assertTrue(shorter.exists(), "link should resolve");
            assertTrue(longer.exists(), "link-extra should resolve");
        }

        try (SmbFile viaShorter = new SmbFile(dfsPath("link") + fileName, context);
                SmbFile viaLonger = new SmbFile(dfsPath("link-extra") + fileName, context)) {
            assertTrue(viaShorter.exists(), "the file should be reachable through the link pointing at its share");
            assertFalse(viaLonger.exists(), "link-extra points at a different share, so the file must not be reachable through it");
        }
    }

    @Test
    @DisplayName("a link with a dead first target fails over to a live one")
    void deadTargetFailsOver() throws Exception {
        try (SmbFile viaDfs = new SmbFile(dfsPath("multi"), server().context())) {
            assertTrue(viaDfs.exists(), "the namespace should have fallen back to the reachable target");
        }
    }

    @Test
    @DisplayName("a link whose every target is dead reports a failure")
    void deadLinkFails() throws Exception {
        final CIFSContext context = server().context();
        assertThrows(Exception.class, () -> {
            try (SmbFile viaDfs = new SmbFile(dfsPath("broken"), context)) {
                viaDfs.listFiles();
            }
        }, "a link with no reachable target must not silently succeed");
    }
}
