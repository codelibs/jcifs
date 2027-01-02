/*
 * © 2027 CodeLibs, Inc.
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
package org.codelibs.jcifs.smb.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A copy of a directory that is told to ignore failures, with one file that does not fit on the target: the
 * others have to be copied.
 */
class CopyFailureIT extends AbstractSmbIT {

    private static final int SMALL_FILES = 6;

    private SmbFile source;
    private SmbFile target;

    @AfterEach
    void removeWorkDirs() {
        deleteQuietly(this.target);
        deleteQuietly(this.source);
    }

    @Test
    @DisplayName("a file that cannot be written does not keep the files after it from being copied")
    void filesAfterAFailedOneAreCopied() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.ignoreCopyToException", "true");
        final CIFSContext first = server().context(props);
        // two sessions, so that the data travels through the client
        final CIFSContext second = server().context(SmbServerResolver.secondaryUser(), server().password(), props);
        this.source = createWorkDir(first, server().share());
        this.target = createWorkDir(second, "small");
        // the targets exist already, so writing them needs no room beyond what truncating them frees
        for (int i = 0; i <= SMALL_FILES; i++) {
            writeFile(this.source, "s" + i + ".txt", "new s" + i + ".txt");
            writeFile(this.target, "s" + i + ".txt", "old s" + i + ".txt");
        }
        // the file the copy comes to first is made too big for the target
        final SmbFile[] files = this.source.listFiles();
        writeTooBigForTheShare(files[0], second);

        this.source.copyTo(this.target);

        for (int i = 1; i < files.length; i++) {
            final String name = files[i].getName();
            try (InputStream in = new SmbFile(this.target, name).getInputStream()) {
                assertEquals("new " + name, new String(in.readAllBytes(), StandardCharsets.UTF_8), name);
            }
        }
    }

    private void writeTooBigForTheShare(final SmbFile file, final CIFSContext context) throws Exception {
        final long free;
        try (SmbFile small = new SmbFile(server().url("small", ""), context)) {
            free = small.getDiskFreeSpace();
        }
        assertTrue(free < 64 * 1024 * 1024, "the share 'small' is not small: " + free + " bytes are free");
        final byte[] block = new byte[64 * 1024];
        try (OutputStream out = file.getOutputStream()) {
            for (long written = 0; written <= free + 1024 * 1024; written += block.length) {
                out.write(block);
            }
        }
    }
}
