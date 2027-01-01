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

import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * A server reached by a name that only an LMHOSTS file has: one given in the file itself, and one in a file that it
 * includes from a share of the server.
 */
@RequiresBackend(SmbBackend.SAMBA)
class LegacyLmhostsIT extends LegacySambaIT {

    @TempDir
    Path temp;

    @ParameterizedTest(name = "{0}, {1}")
    // the directives are written in lowercase and hold an "i", which Turkish uppercases differently
    @CsvSource({ "legacy, en", "legacy, tr", "new, en", "new, tr" })
    @DisplayName("names from an LMHOSTS file and from the file it includes resolve")
    void namesFromAnIncludedFileResolve(final String api, final String language) throws Exception {
        final String address = Arrays.stream(InetAddress.getAllByName(samba.getHost()))
                .filter(Inet4Address.class::isInstance)
                .findFirst()
                .orElseThrow()
                .getHostAddress();
        final String directory = newDirectory();
        shell("cd /srv/share/" + directory + " && printf '" + address + " includedalias\\n' > included.txt && printf content > data.txt"
                + " && chmod 0666 included.txt data.txt");

        // the include names the server by the alias of the line above it
        final String include = "#include \\\\filealias:" + samba.getMappedPort(445) + "\\" + server().share() + "\\" + directory + "\\";
        String lmhosts = address + " filealias\n";
        if ("legacy".equals(api)) {
            // the first of the alternatives is not there
            lmhosts += "#begin_alternate\n" + include + "missing.txt\n" + include + "included.txt\n#end_alternate\n";
        } else {
            lmhosts += include + "included.txt\n";
        }
        final Path file = Files.writeString(this.temp.resolve("lmhosts"), lmhosts);

        runClient(Client.class, DEFAULTS,
                List.of("-Djcifs.netbios.lmhosts=" + file, "-Djcifs.resolveOrder=LMHOSTS,DNS", "-Djcifs.client.username=" + server().user(),
                        "-Djcifs.client.password=" + server().password(), "-Duser.language=" + language,
                        "-Duser.country=" + language.toUpperCase(Locale.ROOT)),
                api, address, directory, file.toString());
    }

    /** The client, of the legacy API or of the new one. */
    public static final class Client {

        /**
         * @param args server, share, user, password, API, address of the server, directory and LMHOSTS file
         */
        public static void main(final String[] args) {
            try {
                final String port = args[0].substring(args[0].lastIndexOf(':') + 1);
                final String path = ":" + port + "/" + args[1] + "/" + args[6] + "/data.txt";
                for (final String alias : new String[] { "includedalias", "filealias" }) {
                    if ("legacy".equals(args[4])) {
                        assertEquals(args[5], UniAddress.getByName(alias).getHostAddress(), alias);
                        assertContent(new SmbFileInputStream("smb1://" + alias + path));
                    } else {
                        newApi(args, alias, path);
                    }
                }
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }

        private static void newApi(final String[] args, final String alias, final String path) throws Exception {
            final Properties properties = new Properties();
            properties.setProperty("jcifs.netbios.lmhosts", args[7]);
            properties.setProperty("jcifs.resolveOrder", "LMHOSTS,DNS");
            // the included file is read with the credentials of the configuration
            properties.setProperty("jcifs.client.username", args[2]);
            properties.setProperty("jcifs.client.password", args[3]);
            final CIFSContext context = new BaseContext(new PropertyConfiguration(properties));
            try {
                assertEquals(args[5], context.getNameServiceClient().getByName(alias).getHostAddress(), alias);
                try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile("smb://" + alias + path, context)) {
                    assertContent(file.getInputStream());
                }
            } finally {
                context.close();
            }
        }

        private static void assertContent(final InputStream stream) throws IOException {
            try (InputStream in = stream) {
                assertEquals("content", new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
        }
    }
}
