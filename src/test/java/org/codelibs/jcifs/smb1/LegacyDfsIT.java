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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * The legacy classes through the links of a standalone DFS root. A referral names no port, so the legacy classes use
 * that of the URL, which is why the links of the server, pointing back at it, can be followed on any port.
 */
@RequiresBackend(SmbBackend.SAMBA)
class LegacyDfsIT extends LegacySambaIT {

    @ParameterizedTest(name = "{0}, {1}")
    @CsvSource({ "defaults, en", "signed, en", "no-extended-security, en",
            // the referral cache is keyed by the lowercased path, which holds an "I"
            "defaults, tr" })
    @DisplayName("a DFS link leads to its own target")
    void linkLeadsToItsOwnTarget(final String profile, final String language) throws Exception {
        run(profile, language, "links");
    }

    @Test
    @DisplayName("a file below a DFS link is the one the URL names")
    void fileBelowALinkIsTheOneNamed() throws Exception {
        run(DEFAULTS, "en", "below");
    }

    @Test
    @DisplayName("deleting a DFS link taken from a listing leaves what it leads to")
    void listedLinkIsNotDeletedThrough() throws Exception {
        run(DEFAULTS, "en", "listed");
    }

    private static void run(final String profile, final String language, final String scenario) throws Exception {
        final String marker = "legacy-dfs-" + System.nanoTime();
        for (final String share : List.of("share", "users")) {
            final String directory = "/srv/" + share + "/" + marker + "-" + share;
            shell("mkdir " + directory + " && chmod 0777 " + directory + " && printf '" + share + "' > " + directory + "/INDEX.txt");
        }

        runClient(Client.class, profile, List.of("-Duser.language=" + language, "-Duser.country=" + language.toUpperCase(Locale.ROOT)),
                scenario, marker);
    }

    /** The legacy client. */
    public static final class Client {

        /**
         * @param args server, share, user, password, scenario and marker
         */
        public static void main(final String[] args) {
            try {
                final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", args[2], args[3]);
                if ("links".equals(args[4])) {
                    links("smb1://" + args[0] + "/", auth, args[5]);
                } else if ("listed".equals(args[4])) {
                    listed("smb1://" + args[0] + "/", auth, args[5]);
                } else {
                    below("smb1://" + args[0] + "/dfs/link/" + args[5] + "-share/", auth);
                }
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }

        private static void links(final String server, final NtlmPasswordAuthentication auth, final String marker) throws Exception {
            // "link" leads to share and "link-extra" to users; asked twice, so that the cached referrals are used too.
            // "interlink" and "same" lead to roots with links of their own.
            final String[][] paths =
                    { { "dfs/link", "share" }, { "dfs/link-extra", "users" }, { "dfs/link", "share" }, { "DFS/LINK-EXTRA", "users" },
                            { "DFS/LINK", "share" }, { "dfs/interlink/link", "share" }, { "dfs/same/link-extra", "users" } };
            for (final String[] path : paths) {
                final SmbFile root = new SmbFile(server + path[0] + "/", auth);
                final List<String> names = Arrays.asList(root.list());
                assertTrue(names.contains(marker + "-" + path[1]), path[0] + ": " + names);
                assertEquals(1, names.stream().filter(name -> name.startsWith(marker)).count(), path[0] + ": " + names);
                assertNotNull(root.getDfsPath(), "no referral was followed for " + root.getPath());
                assertTrue(root.getDfsPath().contains("/" + path[1] + "/"), root.getDfsPath());
            }
        }

        private static void listed(final String server, final NtlmPasswordAuthentication auth, final String marker) throws Exception {
            // an entry of a listing is not asked for its attributes again, so nothing has followed the link yet
            final SmbFile link = Arrays.stream(new SmbFile(server + "dfs/", auth).listFiles())
                    .filter(file -> "link/".equalsIgnoreCase(file.getName()))
                    .findFirst()
                    .orElseThrow();
            final SmbException e = assertThrows(SmbException.class, link::delete);
            assertTrue(e.getMessage().contains("Cannot delete through a DFS link"), e.toString());
            assertTrue(new SmbFile(server + "share/" + marker + "-share/INDEX.txt", auth).exists());
        }

        private static void below(final String directory, final NtlmPasswordAuthentication auth) throws Exception {
            final SmbFile folder = new SmbFile(directory, auth);
            assertEquals(List.of("INDEX.txt"), Arrays.asList(folder.list()));
            try (InputStream in = new SmbFileInputStream(new SmbFile(folder, "INDEX.txt"))) {
                assertEquals("share", new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
            try (OutputStream out = new SmbFileOutputStream(new SmbFile(folder, "written.txt"))) {
                out.write(1);
            }
            assertEquals(1, new SmbFile(folder, "written.txt").length());
        }
    }
}
