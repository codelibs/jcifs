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
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The legacy {@code copyTo} of a directory with one file that does not fit on the target. It ignores failures
 * unless it is told otherwise.
 */
@RequiresBackend(SmbBackend.SAMBA)
class LegacyCopyFailureIT extends LegacySambaIT {

    private static final int FILES = 7;

    /** The tests share a volume that each of them fills. */
    @BeforeEach
    void emptyTheSmallShare() throws Exception {
        shell("find /srv/small -mindepth 1 -delete");
    }

    @Test
    @DisplayName("a file that cannot be written does not keep the files after it from being copied, and is closed")
    void filesAfterAFailedOneAreCopied() throws Exception {
        runClient(Client.class, DEFAULTS, List.of(), "ignored", newTree());
    }

    @Test
    @DisplayName("a file that cannot be written is closed when the failure is reported")
    void aReportedFailureClosesTheTarget() throws Exception {
        runClient(Client.class, DEFAULTS, List.of("-Djcifs.client.ignoreCopyToException=false"), "reported", newTree());
    }

    /** A directory of files, and on the share "small" older copies of them. */
    private static String newTree() throws Exception {
        final String name = newDirectory();
        shell("cd /srv/share/" + name + " && mkdir /srv/small/" + name + " && for i in $(seq " + FILES
                + "); do echo \"new s$i.txt\" > s$i.txt; echo \"old s$i.txt\" > /srv/small/" + name
                + "/s$i.txt; done && chmod -R 0777 /srv/share/" + name + " /srv/small/" + name);
        return name;
    }

    /** Arguments: server, share, user, password, what to do and the directory. */
    public static final class Client {

        public static void main(final String[] args) {
            try {
                final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", args[2], args[3]);
                final String server = "smb1://" + args[0] + "/";
                final SmbFile source = new SmbFile(server + args[1] + "/" + args[5] + "/", auth);
                final SmbFile target = new SmbFile(server + "small/" + args[5] + "/", auth);
                // the file the copy comes to first is made too big for the target
                final SmbFile[] files = source.listFiles();
                try (OutputStream out = new SmbFileOutputStream(files[0])) {
                    out.write(new byte[5 * 1024 * 1024]);
                }
                if ("ignored".equals(args[4])) {
                    source.copyTo(target);
                    for (int i = 1; i < files.length; i++) {
                        final String name = files[i].getName();
                        try (InputStream in = new SmbFileInputStream(new SmbFile(target, name))) {
                            assertEquals("new " + name + "\n", new String(in.readAllBytes(), StandardCharsets.UTF_8), name);
                        }
                    }
                } else {
                    assertThrows(SmbException.class, () -> source.copyTo(target));
                }
                // refused while the copy still holds the file open, as it shares nothing
                final SmbFile big = new SmbFile(target.getPath() + files[0].getName(), auth, SmbFile.FILE_NO_SHARE);
                try (InputStream in = new SmbFileInputStream(big)) {
                    in.read();
                }
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }
    }
}
