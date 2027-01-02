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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.NtStatus;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** A copy the server makes, to a share that has not the room for it. */
// SMB1 has no server side copy
@RequiresDialect(DialectVersion.SMB202)
class ServerSideCopyFailureIT extends AbstractSmbIT {

    private static final int SMALL_FILES = 6;

    private SmbFile source;
    private SmbFile target;

    @AfterEach
    void removeWorkDirs() {
        deleteQuietly(this.target);
        deleteQuietly(this.source);
    }

    @Test
    @DisplayName("a copy that does not fit is reported as a full disk")
    void aCopyThatDoesNotFitIsReported() throws Exception {
        final CIFSContext context = server().context();
        this.source = createWorkDir(context, server().share());
        this.target = createWorkDir(context, "small");
        final SmbFile big = new SmbFile(this.source, "big.bin");
        writeTooBigForTheShare(big, context);

        final SmbException e = assertThrows(SmbException.class, () -> big.copyTo(new SmbFile(this.target, "big.bin")));

        // wrapped in what says which copy failed
        Throwable cause = e;
        while (cause.getCause() instanceof SmbException) {
            cause = cause.getCause();
        }
        assertEquals(NtStatus.NT_STATUS_DISK_FULL, ((SmbException) cause).getNtStatus(), e.toString());
    }

    @Test
    @DisplayName("ignoring failures, the files after one that does not fit are copied")
    void filesAfterAFailedOneAreCopied() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.ignoreCopyToException", "true");
        final CIFSContext context = server().context(props);
        this.source = createWorkDir(context, server().share());
        this.target = createWorkDir(context, "small");
        // the targets exist already, so writing them needs no room beyond what truncating them frees
        for (int i = 0; i <= SMALL_FILES; i++) {
            writeFile(this.source, "s" + i + ".txt", "new s" + i + ".txt");
            writeFile(this.target, "s" + i + ".txt", "old s" + i + ".txt");
        }
        // the file the copy comes to first is made too big for the target
        final SmbFile[] files = this.source.listFiles();
        writeTooBigForTheShare(files[0], context);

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
