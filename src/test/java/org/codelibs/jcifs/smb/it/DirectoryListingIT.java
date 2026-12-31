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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import java.util.UUID;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CloseableIterator;
import org.codelibs.jcifs.smb.SmbResource;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Listings that take more than one reply, and list sizes away from the default.
 */
class DirectoryListingIT extends AbstractSmbIT {

    private static final int FILE_COUNT = 120;

    /** Small enough that a reply holds only a handful of entries. */
    private static final String SMALL_PAGE_SIZE = "2048";

    private String workDirName;

    private final List<String> names = new ArrayList<>();

    @BeforeEach
    void createDirectoryOfFiles() throws Exception {
        this.workDirName = "it-" + UUID.randomUUID();
        try (SmbFile dir = directory(server().context())) {
            dir.mkdirs();
            for (int i = 0; i < FILE_COUNT; i++) {
                final String name = String.format("entry-%03d.txt", i);
                try (SmbFile file = new SmbFile(dir, name)) {
                    file.createNewFile();
                }
                this.names.add(name);
            }
        }
    }

    @AfterEach
    void removeDirectory() throws Exception {
        deleteQuietly(directory(server().context()));
    }

    @ParameterizedTest
    @ValueSource(strings = { "200", SMALL_PAGE_SIZE, "65636", "1048576" })
    @DisplayName("a listing returns every entry whatever the list size")
    void listingReturnsEveryEntry(final String listSize) throws Exception {
        try (SmbFile dir = directory(context(listSize))) {
            final String[] listed = dir.list();
            Arrays.sort(listed);
            assertArrayEquals(this.names.toArray(), listed);
        }
    }

    @Test
    @DisplayName("a name filter finds an entry that only a late reply holds")
    void nameFilterFindsEntryInLateReply() throws Exception {
        try (SmbFile dir = directory(context(SMALL_PAGE_SIZE))) {
            // the server returns entries in its own order, so take the one it hands out last
            final String[] all = dir.list();
            final String last = all[all.length - 1];

            assertArrayEquals(new String[] { last }, dir.list((parent, name) -> name.equals(last)));

            final List<String> children = new ArrayList<>();
            try (CloseableIterator<SmbResource> it = dir.children((parent, name) -> name.equals(last))) {
                while (it.hasNext()) {
                    try (SmbResource child = it.next()) {
                        children.add(child.getName());
                    }
                }
            }
            assertEquals(List.of(last), children);
        }
    }

    @Test
    @DisplayName("information queries work with a list size above 64 KiB")
    void informationQueriesWithLargeListSize() throws Exception {
        try (SmbFile dir = directory(context("1048576")); SmbFile file = new SmbFile(dir, this.names.get(0))) {
            assertNotNull(file.getSecurity());
            assertTrue(dir.getDiskFreeSpace() > 0);
        }
    }

    private SmbFile directory(final CIFSContext context) throws Exception {
        return new SmbFile(server().url(server().share(), this.workDirName + "/"), context);
    }

    private static CIFSContext context(final String listSize) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.listSize", listSize);
        return server().context(props);
    }
}
