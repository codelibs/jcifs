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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.MalformedURLException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A ":" in a child name is part of the name, not the end of a URL scheme.
 */
class SmbFileChildNameTest {

    private static final String DIR = "smb1://server/share/dir/";

    private NtlmPasswordAuthentication auth;
    private SmbFile dir;

    @BeforeEach
    void setUp() throws Exception {
        this.auth = new NtlmPasswordAuthentication("DOMAIN", "crawler", "secret");
        this.dir = new SmbFile(DIR, this.auth);
    }

    private void assertChild(final String name, final SmbFile child) {
        assertEquals(this.dir.getPath() + name, child.getPath());
        assertEquals("\\dir\\" + name, child.getUncPath0());
    }

    private SmbFile listed(final String name) throws Exception {
        return new SmbFile(this.dir, name, SmbFile.TYPE_FILESYSTEM, SmbFile.ATTR_ARCHIVE, 0L, 0L, 1L);
    }

    @ParameterizedTest
    @ValueSource(strings = { "a:b.jpg", "file.txt:stream", "smb:x" })
    @DisplayName("every constructor taking a child name keeps a \":\" in it")
    void childNameWithColon(final String name) throws Exception {
        assertChild(name, new SmbFile(this.dir, name));
        assertChild(name, new SmbFile(this.dir, name, SmbFile.FILE_SHARE_READ));
        assertChild(name, new SmbFile(DIR, name));
        assertChild(name, new SmbFile(DIR, name, this.auth));
        assertChild(name, new SmbFile(DIR, name, this.auth, SmbFile.FILE_SHARE_READ));
    }

    @ParameterizedTest
    @ValueSource(strings = { "a:b.jpg", "url:c", "smb:x" })
    @DisplayName("a listed name containing \":\" keeps its own URL")
    void listedNameWithColon(final String name) throws Exception {
        assertChild(name, listed(name));
    }

    @ParameterizedTest
    @ValueSource(strings = { "/share2/a:b", "smb://other/share2/", "smb1://other/share2/" })
    @DisplayName("an absolute name is still resolved as one")
    void absoluteName(final String name) throws Exception {
        final String expected = name.startsWith("/") ? "smb1://server" + name : name;

        assertEquals(new SmbFile(expected, this.auth).getPath(), new SmbFile(this.dir, name).getPath());
    }

    @ParameterizedTest
    @ValueSource(strings = { "smb://other/share", "//other/share", " //other/share" })
    @DisplayName("a listed name never moves the child to another server")
    void listedNameKeepsServer(final String name) throws Exception {
        assertEquals("server", listed(name).getServer());
    }

    @Test
    @DisplayName("a listed name is never read as the query of the URL")
    void listedNameIsNotAQuery() throws Exception {
        assertNull(listed("x?server=other").getURL().getQuery());
    }

    @Test
    @DisplayName("a child of a server URL without a trailing slash has no \"/./\" in its URL")
    void childOfServerWithoutTrailingSlash() throws Exception {
        final SmbFile server = new SmbFile("smb1://127.0.0.1", this.auth);
        final String file = new SmbFile("smb1://127.0.0.1/share/file.txt:stream", this.auth).getPath();

        assertEquals(file, new SmbFile("smb1://127.0.0.1", "share/file.txt:stream", this.auth).getPath());
        assertEquals(file, new SmbFile(server, "share/file.txt:stream").getPath());
        assertEquals(new SmbFile("smb1://127.0.0.1/a:b", this.auth).getPath(),
                new SmbFile(server, "a:b", SmbFile.TYPE_SHARE, 0, 0L, 0L, 0L).getPath());
    }

    @Test
    @DisplayName("a null name is rejected as a malformed URL")
    void nullName() {
        assertThrows(MalformedURLException.class, () -> new SmbFile(this.dir, (String) null));
        assertThrows(MalformedURLException.class, () -> new SmbFile(DIR, (String) null));
    }

    @Test
    @DisplayName("an IPv6 server below the workgroup root is not mistaken for a child name")
    void ipv6ServerBelowWorkgroupRoot() throws Exception {
        assertEquals("[fe80::1]", new SmbFile("smb1://", "[fe80::1]/share/").getServer());
    }
}
