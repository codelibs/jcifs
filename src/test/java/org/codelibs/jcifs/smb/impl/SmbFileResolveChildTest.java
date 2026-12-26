/*
 * © 2025 CodeLibs, Inc.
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
package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.context.SingletonContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Regression tests for issue #83: a child resolved below a resource that does not carry a trailing slash was glued to
 * the last segment of the parent path.
 */
class SmbFileResolveChildTest {

    private static CIFSContext context() {
        return SingletonContext.getInstance();
    }

    @Test
    @DisplayName("resolve() below a directory without a trailing slash yields a child, not a glued sibling")
    void testResolveChildOfDirectoryWithoutTrailingSlash() throws Exception {
        try (SmbFile root = new SmbFile("smb://host/testshare/", context());
                SmbFile nested = (SmbFile) root.resolve("nested");
                SmbFile child = (SmbFile) nested.resolve("a.txt")) {
            assertEquals("/testshare/nested", nested.getLocator().getURLPath());

            assertEquals("a.txt", child.getName());
            assertEquals("/testshare/nested/a.txt", child.getLocator().getURLPath());
            assertEquals("\\nested\\a.txt", child.getLocator().getUNCPath());
            assertEquals("smb://host/testshare/nested/a.txt", child.getURL().toString());
            assertEquals("smb://host/testshare/nested/a.txt", child.getCanonicalPath());
        }
    }

    @Test
    @DisplayName("enumerated children of a resource resolved without a trailing slash keep their own name")
    void testEnumeratedChildOfDirectoryWithoutTrailingSlash() throws Exception {
        try (SmbFile root = new SmbFile("smb://host/testshare/", context()); SmbFile nested = (SmbFile) root.resolve("nested")) {
            // this is what DirFileEntryAdapterIterator#adapt does for every directory entry
            try (SmbFile file = new SmbFile(nested, "a.txt", true, SmbConstants.TYPE_FILESYSTEM, 0, 0L, 0L, 0L, 0L, 0L);
                    SmbFile dir = new SmbFile(nested, "level2", true, SmbConstants.TYPE_FILESYSTEM, SmbConstants.ATTR_DIRECTORY, 0L, 0L, 0L,
                            0L, 0L)) {
                assertEquals("a.txt", file.getName());
                assertEquals("\\nested\\a.txt", file.getLocator().getUNCPath());
                assertEquals("smb://host/testshare/nested/a.txt", file.getURL().toString());

                assertEquals("level2/", dir.getName());
                assertEquals("\\nested\\level2\\", dir.getLocator().getUNCPath());
                assertEquals("smb://host/testshare/nested/level2/", dir.getURL().toString());
            }
        }
    }

    @Test
    @DisplayName("a resolve() chain below a share root keeps every segment")
    void testResolveChainKeepsEverySegment() throws Exception {
        try (SmbFile root = new SmbFile("smb://host/testshare/", context());
                SmbFile l1 = (SmbFile) root.resolve("nested");
                SmbFile l2 = (SmbFile) l1.resolve("level2");
                SmbFile l3 = (SmbFile) l2.resolve("level3")) {
            assertEquals("level3", l3.getName());
            assertEquals("/testshare/nested/level2/level3", l3.getLocator().getURLPath());
            assertEquals("\\nested\\level2\\level3", l3.getLocator().getUNCPath());
            assertEquals("smb://host/testshare/nested/level2/level3", l3.getURL().toString());
        }
    }

    @Test
    @DisplayName("resolving below a share URL without a trailing slash keeps the share")
    void testResolveBelowShareWithoutTrailingSlash() throws Exception {
        try (SmbFile share = new SmbFile("smb://host/testshare", context()); SmbFile child = (SmbFile) share.resolve("a.txt")) {
            assertEquals("a.txt", child.getName());
            assertEquals("testshare", child.getLocator().getShare());
            assertEquals("/testshare/a.txt", child.getLocator().getURLPath());
            assertEquals("\\a.txt", child.getLocator().getUNCPath());
            assertEquals("smb://host/testshare/a.txt", child.getURL().toString());
        }
    }

    @Test
    @DisplayName("an explicit trailing slash keeps working unchanged")
    void testResolveWithTrailingSlashUnchanged() throws Exception {
        try (SmbFile root = new SmbFile("smb://host/testshare/", context());
                SmbFile nested = (SmbFile) root.resolve("nested/");
                SmbFile child = (SmbFile) nested.resolve("a.txt")) {
            assertEquals("nested/", nested.getName());
            assertEquals("a.txt", child.getName());
            assertEquals("/testshare/nested/a.txt", child.getLocator().getURLPath());
            assertEquals("\\nested\\a.txt", child.getLocator().getUNCPath());
            assertEquals("smb://host/testshare/nested/a.txt", child.getURL().toString());
        }
    }

    @Test
    @DisplayName("a child name containing a colon is not taken for a URL scheme (issue #133)")
    void testChildNameWithColon() throws Exception {
        try (SmbFile dir = new SmbFile("smb://host/testshare/dir/", context());
                SmbFile resolved = new SmbFile(dir, "a:b.jpg");
                SmbFile listed = new SmbFile(dir, "url:c", true, SmbConstants.TYPE_FILESYSTEM, 0, 0L, 0L, 0L, 0L, 0L)) {
            assertEquals("smb://host/testshare/dir/a:b.jpg", resolved.getURL().toString());
            assertEquals("smb://host/testshare/dir/url:c", listed.getURL().toString());
        }
    }

    @Test
    @DisplayName("a child of a server URL without a trailing slash has no \"/./\" in its URL")
    void testChildOfServerWithoutTrailingSlash() throws Exception {
        try (SmbFile server = new SmbFile("smb://127.0.0.1", context());
                SmbFile resolved = (SmbFile) server.resolve("public/");
                SmbFile listed =
                        new SmbFile(server, "public", true, SmbConstants.TYPE_SHARE, SmbConstants.ATTR_DIRECTORY, 0L, 0L, 0L, 0L, 0L)) {
            assertEquals("smb://127.0.0.1/public/", resolved.getURL().toString());
            assertEquals("smb://127.0.0.1/public/", listed.getURL().toString());
        }
    }

    @ParameterizedTest
    @CsvSource({ "smb://host/share/foo/bar/, /share2/zig/zag, smb://host/share2/zig/zag", "smb://host/share/zig/zag, /, smb://host/",
            "smb://127.0.0.1, /share2/zig, smb://127.0.0.1/share2/zig", "smb://host/share/zig/zag, smb://foo/bar/, smb://foo/bar/",
            "smb://host/share/zig/zag, SMB://foo/bar/, smb://foo/bar/" })
    @DisplayName("a second argument starting with \"/\" or \"smb://\" is an absolute reference, as documented")
    void testAbsoluteSecondArgument(final String parent, final String name, final String expected) throws Exception {
        try (SmbFile dir = new SmbFile(parent, context()); SmbFile file = new SmbFile(dir, name)) {
            assertEquals(expected, file.getURL().toString());
        }
    }

    @ParameterizedTest
    @CsvSource({ "//other/share", "smb://other/share" })
    @DisplayName("a name from a directory listing never moves the child to another server")
    void testListedNameKeepsServer(final String name) throws Exception {
        try (SmbFile dir = new SmbFile("smb://host/testshare/dir/", context());
                SmbFile listed = new SmbFile(dir, name, true, SmbConstants.TYPE_FILESYSTEM, 0, 0L, 0L, 0L, 0L, 0L)) {
            assertEquals("host", listed.getURL().getHost());
        }
    }

    @ParameterizedTest
    @CsvSource(nullValues = "NULL", value = {
            // parent, name, server, share, UNC path, URL path
            "smb://host/share/foo/bar/, /share2/zig/zag, host, share2, \\zig\\zag, /share2/zig/zag",
            "smb://host/share/foo/bar/, /share2/zig/, host, share2, \\zig\\, /share2/zig/",
            "smb://host/share/foo/bar/, /share2, host, share2, \\, /share2", "smb://host/share/zig/zag, /, host, NULL, \\, /",
            "smb://127.0.0.1, /share2/zig, 127.0.0.1, share2, \\zig, /share2/zig",
            "smb://host/share/dir/, smb://127.0.0.1/public/y.txt, 127.0.0.1, public, \\y.txt, /public/y.txt",
            "smb://host/share/dir/, SMB://127.0.0.1/public/y.txt, 127.0.0.1, public, \\y.txt, /public/y.txt",
            "smb://host/share/dir/, //127.0.0.1/public/y.txt, 127.0.0.1, public, \\y.txt, /public/y.txt" })
    @DisplayName("an absolute second argument is read and written where its URL points, not below the parent")
    void testAbsoluteSecondArgumentLocation(final String parent, final String name, final String server, final String share,
            final String unc, final String urlPath) throws Exception {
        try (SmbFile dir = new SmbFile(parent, context()); SmbFile file = new SmbFile(dir, name)) {
            assertEquals(server, file.getLocator().getServer());
            assertEquals(share, file.getLocator().getShare());
            assertEquals(unc, file.getLocator().getUNCPath());
            assertEquals(urlPath, file.getLocator().getURLPath());
        }
    }

    @Test
    @DisplayName("characters a URL treats specially stay part of the file name of an absolute second argument")
    void testAbsoluteSecondArgumentKeepsSpecialCharacters() throws Exception {
        try (SmbFile dir = new SmbFile("smb://host/share/dir/", context()); SmbFile file = new SmbFile(dir, "/share2/a#1 ?.txt ")) {
            assertEquals("\\a#1 ?.txt ", file.getLocator().getUNCPath());
        }
    }

    @Test
    @DisplayName("a listed name starting with \"/\" never moves the child to another share")
    void testListedNameKeepsShare() throws Exception {
        try (SmbFile dir = new SmbFile("smb://host/testshare/dir/", context());
                SmbFile listed = new SmbFile(dir, "/other/x", true, SmbConstants.TYPE_FILESYSTEM, 0, 0L, 0L, 0L, 0L, 0L)) {
            assertEquals("testshare", listed.getLocator().getShare());
            assertTrue(listed.getLocator().getUNCPath().startsWith("\\dir\\"));
        }
    }
}
