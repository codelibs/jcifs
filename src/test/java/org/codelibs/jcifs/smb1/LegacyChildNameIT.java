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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The file that is read and written is the one the name given to a legacy constructor, or returned by a listing,
 * stands for. The result is checked on the server, with the client that comes with it.
 */
@RequiresBackend(SmbBackend.SAMBA)
class LegacyChildNameIT extends LegacySambaIT {

    /**
     * Names below the directory itself. A ":" addresses an alternate data stream of the file named before it. The files
     * whose streams are used are not written themselves: Samba 4.15 drops the streams of a file that is overwritten.
     */
    private static final List<String> CHILDREN = List.of("plain.txt", "sub/inner.txt", "streamed.txt:stream", "sub/streamed.txt:st", "a:b",
            "url:x", "URL:y", "smb:x", "C:notes", "h#sh:1");

    private static final List<String> LISTED =
            List.of("a#b", "#x", "100%", "%41", "sp ace", "semi;colon", "am&p", "a+b=c", "~$d.txt", "\u00e9\u6f22.txt", "d#r/in");

    @ParameterizedTest
    @ValueSource(strings = { "stringString", "stringStringAuth", "stringStringAuthShareAccess", "fileString", "fileStringShareAccess" })
    @DisplayName("a child constructor reads and writes the file its name stands for")
    void childConstructorReachesTheNamedFile(final String variant) throws Exception {
        final String directory = newDirectory();
        final String other = newDirectory();
        final List<String> expected = new ArrayList<>();
        CHILDREN.forEach(name -> expected.add(directory + "/" + name));
        // where "../", "/share/", "//server/share/" and "smb://" lead
        List.of("up:1", "abs:1", "net:1", "smb-url", "smb1-url").forEach(name -> expected.add(other + "/" + name));

        readAndWrite(variant, directory, other, expected);
    }

    @Test
    @DisplayName("a child of a server URL without a trailing slash is reached")
    void childOfAServerUrlReachesTheNamedFile() throws Exception {
        final String directory = newDirectory();
        final List<String> expected = new ArrayList<>();
        CHILDREN.forEach(name -> expected.add(directory + "/" + name));

        readAndWrite("serverUrl", directory, newDirectory(), expected);
    }

    @Test
    @DisplayName("a listed file reads as the file of that name, whatever characters the name holds")
    void listedChildReachesTheListedFile() throws Exception {
        final String directory = newDirectory();
        for (final String name : LISTED) {
            create(directory + "/" + name);
        }

        runClient(Client.class, DEFAULTS, List.of(), "listed", directory);
    }

    private static void readAndWrite(final String variant, final String directory, final String other, final List<String> expected)
            throws Exception {
        for (final String path : expected) {
            create(path);
        }

        // for the constructor that takes no credentials and a name that replaces the server part of the URL
        runClient(Client.class, DEFAULTS,
                List.of("-Djcifs.client.username=" + server().user(), "-Djcifs.client.password=" + server().password()), variant, directory,
                other);

        // nothing was created beside the files that were there, names being compared as the server compares them
        final Set<String> files = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        expected.forEach(path -> files.add(path.replaceFirst(":[^/]*$", "")));
        final Set<String> found = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        shell("cd /srv/share && find " + directory + " " + other + " -type f").lines().forEach(found::add);
        assertEquals(files, found);
        for (final String path : expected) {
            // a server URL can only name what is below the directory
            if (!"serverUrl".equals(variant) || path.startsWith(directory + "/")) {
                assertEquals("written " + path, smbclient("get \"" + path + "\" -"), path);
            }
        }
    }

    /** Creates a file or a stream holding "original " and its path. */
    private static void create(final String path) throws Exception {
        final String file = path.replaceFirst(":[^/]*$", "");
        final String parent = file.substring(0, file.lastIndexOf('/'));
        final boolean stream = !file.equals(path);
        shell("mkdir -p '/srv/share/" + parent + "' && chmod 0777 '/srv/share/" + parent + "' && printf '%s' 'original " + path + "' > "
                + (stream ? "/tmp/content" : "'/srv/share/" + path + "' && chmod 0666 '/srv/share/" + path + "'"));
        if (stream) {
            // only an SMB client can make a stream, so the one that comes with the server does
            smbclient("put /tmp/content \"" + path + "\"");
        }
    }

    private static String smbclient(final String command) throws Exception {
        return shell("smbclient //localhost/" + STREAMS_SHARE + " -U '" + server().user() + "%" + server().password() + "' -c '" + command
                + "' 2>/tmp/smbclient.log");
    }

    /** The legacy client. */
    public static final class Client {

        /**
         * @param args server, share, user, password, scenario, directory and possibly a second directory
         */
        public static void main(final String[] args) {
            try {
                final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", args[2], args[3]);
                if ("listed".equals(args[4])) {
                    listed("smb1://" + args[0] + "/" + args[1] + "/" + args[5] + "/", auth, args[5]);
                } else {
                    children(args[0], args[2], args[3], args[4], args[5], args[6]);
                }
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }

        private static void children(final String server, final String user, final String password, final String variant,
                final String directory, final String other) throws Exception {
            final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", user, password);
            final String path = "/" + STREAMS_SHARE + "/" + directory + "/";
            final String withUser = "smb1://" + user + ":" + password + "@" + server + path;

            // name given to the constructor, and the file it stands for
            final Map<String, String> names = new LinkedHashMap<>();
            CHILDREN.forEach(name -> names.put(name, directory + "/" + name));
            if (!"serverUrl".equals(variant)) {
                final String there = "/" + STREAMS_SHARE + "/" + other + "/";
                names.put("../" + other + "/up:1", other + "/up:1");
                names.put(there + "abs:1", other + "/abs:1");
                names.put("//" + server + there + "net:1", other + "/net:1");
                names.put("smb://" + server + there + "smb-url", other + "/smb-url");
                names.put("smb1://" + server + there + "smb1-url", other + "/smb1-url");
            }

            final List<String> failures = new ArrayList<>();
            names.forEach((name, target) -> {
                try {
                    final SmbFile file = switch (variant) {
                    case "stringString" -> new SmbFile(withUser, name);
                    case "stringStringAuth" -> new SmbFile("smb1://" + server + path, name, auth);
                    case "stringStringAuthShareAccess" -> new SmbFile("smb1://" + server + path, name, auth, SmbFile.FILE_SHARE_READ);
                    case "fileString" -> new SmbFile(new SmbFile("smb1://" + server + path, auth), name);
                    case "fileStringShareAccess" -> new SmbFile(new SmbFile("smb1://" + server + path, auth), name,
                            SmbFile.FILE_SHARE_READ);
                    case "serverUrl" -> new SmbFile("smb1://" + server, STREAMS_SHARE + "/" + directory + "/" + name, auth);
                    default -> throw new IllegalArgumentException(variant);
                    };
                    assertEquals("original " + target, read(file), file.getPath());
                    try (OutputStream out = new SmbFileOutputStream(file)) {
                        out.write(("written " + target).getBytes(StandardCharsets.UTF_8));
                    }
                } catch (final Throwable t) {
                    failures.add(name + ": " + t);
                }
            });
            assertTrue(failures.isEmpty(), String.join("\n", failures));
        }

        private static void listed(final String url, final NtlmPasswordAuthentication auth, final String directory) throws Exception {
            final List<String> failures = new ArrayList<>();
            final Set<String> names = new TreeSet<>();
            for (final SmbFile child : new SmbFile(url, auth).listFiles()) {
                names.add(child.getName());
                try {
                    final SmbFile file = child.isDirectory() ? new SmbFile(child, "in") : child;
                    final String expected = "original " + directory + "/" + child.getName() + (child.isDirectory() ? "in" : "");
                    assertEquals(expected, read(file), file.getPath());
                    // and again from its URL, as a crawler does
                    assertEquals(expected, read(new SmbFile(file.getPath(), auth)), file.getPath());
                } catch (final Throwable t) {
                    failures.add(child.getName() + ": " + t);
                }
            }
            assertTrue(failures.isEmpty(), String.join("\n", failures));
            assertEquals(LISTED.stream().map(name -> name.replaceFirst("/.*", "/")).collect(Collectors.toCollection(TreeSet::new)), names);
        }

        private static String read(final SmbFile file) throws Exception {
            try (InputStream in = new SmbFileInputStream(file)) {
                return new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
        }
    }
}
