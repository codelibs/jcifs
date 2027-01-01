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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.codelibs.jcifs.smb.util.transport.TransportException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.ParameterizedTest;

/**
 * DFS links when a connection breaks or cannot be made.
 *
 * <p>
 * The links of the Samba fixture name {@code localhost} and those of the Windows fixture the computer, so a client that
 * reaches the namespace by the loopback address of a relay takes a link to lead to another server, and connects to it
 * through the same relay. That makes two connections of which one can be broken alone, on any port: unlike {@link DfsIT}
 * these tests do not need 445. The tests restricted to Samba need links only its fixture has, or a client that follows
 * every link again after a broken connection, which it does not against Windows.
 * </p>
 */
@RequiresDialect(DialectVersion.SMB202) // the messages are read as SMB2
class DfsReconnectIT extends AbstractSmbIT {

    private static final int SMB2_TREE_CONNECT = 0x03;
    private static final int SMB2_CREATE = 0x05;

    private SmbFile workDir;

    @BeforeEach
    void requireLinksToLocalhost() {
        assumeTrue(server().backend() != SmbBackend.SAMBA || "localhost".equals(server().host()),
                "the links of the fixture name localhost");
    }

    @AfterEach
    void removeFixtureFiles() {
        deleteQuietly(this.workDir);
    }

    @RequiresBackend(SmbBackend.SAMBA)
    @Test
    @DisplayName("a link to a share of the same name on another server is asked of that server")
    void linkToTheSameShareNameOfAnotherServerConnectsThere() throws Exception {
        final CIFSContext context = server().context();
        final String name = "dfs-" + UUID.randomUUID() + ".txt";
        this.workDir = new SmbFile(server().url(server().dfsRoot(), name), context);
        try (OutputStream out = this.workDir.getOutputStream()) {
            out.write("real".getBytes(StandardCharsets.UTF_8));
        }

        try (TcpRelay relay = relay()) {
            assertEquals("real", read(context, root(relay) + "samename/" + name));
            assertEquals(2, relay.acceptedConnections());
        }
    }

    @Test
    @DisplayName("a request repeated after a broken connection asks for the path on the link's target")
    void repeatedRequestAsksForThePathOnTheTarget() throws Exception {
        final CIFSContext context = server().context();
        final String dirName = "dfs-" + UUID.randomUUID();
        this.workDir = new SmbFile(server().url(server().share(), dirName + "/"), context);
        this.workDir.mkdir();
        writeFile(this.workDir, "file.txt", "real");

        try (TcpRelay relay = relay()) {
            final AtomicBoolean dropped = new AtomicBoolean();
            relay.inspectMessages((fromServer, message) -> {
                // the open sent to the target, which names the path below its share
                if (!fromServer && isCreateOf(message, dirName + "\\file.txt") && dropped.compareAndSet(false, true)) {
                    relay.dropConnections();
                }
            });

            assertEquals("real", read(context, root(relay) + "link/" + dirName + "/file.txt"));
            assertTrue(dropped.get(), "the open on the target should have been cut off");
        }
    }

    @Test
    @DisplayName("a child of the namespace stays on its target when the connection to it breaks")
    void childOfTheNamespaceStaysOnItsTarget() throws Exception {
        final CIFSContext context = server().context();

        try (TcpRelay relay = relay()) {
            // the second connection is the one to the target
            final AtomicBoolean armed = dropDuringAListing(relay, 1);
            try (SmbFile namespace = new SmbFile(root(relay), context); SmbFile link = child(namespace, "link/")) {
                assertTrue(names(link).contains("target.txt"));
                assertEquals(2, relay.acceptedConnections(), "one connection to the namespace and one to the target");

                armed.set(true);
                final List<String> after = names(link);

                assertFalse(armed.get(), "the listing should have been cut off");
                assertTrue(after.contains("target.txt"), "the target share should still be listed, got " + after);
            }
        }
    }

    @RequiresBackend(SmbBackend.SAMBA)
    @Test
    @DisplayName("a child of a directory on a target connects again to its own target")
    void childOfATargetConnectsAgainToItsOwnTarget() throws Exception {
        final CIFSContext context = server().context();

        try (TcpRelay relay = relay()) {
            // "back" leads to the address the namespace was reached by, over the first connection
            final AtomicBoolean armed = dropDuringAListing(relay, 0);
            try (SmbFile parent = new SmbFile(root(relay) + "interlink/", context); SmbFile link = child(parent, "back/")) {
                assertTrue(names(link).contains("target.txt"));

                armed.set(true);
                final List<String> after = names(link);

                assertFalse(armed.get(), "the listing should have been cut off");
                assertTrue(after.contains("target.txt"), "the target share should still be listed, got " + after);
            }
        }
    }

    @Test
    @DisplayName("a link of a second root is followed after the connection to that root breaks")
    void linkOfASecondRootIsFollowedAfterABrokenConnection() throws Exception {
        final CIFSContext context = server().context();

        try (TcpRelay relay = relay()) {
            final AtomicBoolean dropped = new AtomicBoolean();
            relay.inspectMessages((fromServer, message) -> {
                // the open sent to the second root, before it has said that the path leads elsewhere
                if (!fromServer && isCreate(message) && createName(message).endsWith("dfs2\\link\\target.txt")
                        && dropped.compareAndSet(false, true)) {
                    relay.dropConnection(1);
                }
            });

            assertEquals("target file contents\n", read(context, root(relay) + "interlink/link/target.txt"));
            assertTrue(dropped.get(), "the open on the second root should have been cut off");
        }
    }

    @Test
    @DisplayName("a child of the namespace whose target cannot be reached is not answered by the namespace")
    void childOfTheNamespaceWithoutATargetKeepsFailing() throws Exception {
        final CIFSContext context = server().context();
        // the referral is known from here on, so it moves a child's location before the connection to the target fails
        try (SmbFile broken = new SmbFile(server().url(server().dfsRoot(), "broken/"), context)) {
            assertThrows(SmbException.class, broken::exists);
        }

        try (SmbFile namespace = new SmbFile(server().url(server().dfsRoot()), context); SmbFile link = child(namespace, "broken/")) {
            assertThrows(SmbException.class, link::listFiles);
            // the location now names the target, so only that may answer
            assertThrows(SmbException.class, link::listFiles);
            assertThrows(SmbException.class, link::getSecurity);
        }
    }

    @RequiresBackend(SmbBackend.SAMBA)
    @Test
    @DisplayName("a link whose first target tried is down is followed to the one that answers, from then on")
    void targetThatAnswersIsUsedFromThenOn() throws Exception {
        final CIFSContext context = server().context();

        try (SmbFile namespace = new SmbFile(server().url(server().dfsRoot()), context);
                SmbFile listed = child(namespace, "failover/");
                SmbFile named = new SmbFile(server().url(server().dfsRoot(), "failover/"), context)) {
            for (final SmbFile link : List.of(named, listed)) {
                for (int i = 0; i < 2; i++) {
                    final List<String> names = names(link);
                    assertTrue(names.contains("target.txt"), "the reachable target should be listed, got " + names);
                }
                try (SmbFile file = new SmbFile(link, "target.txt"); InputStream in = file.getInputStream()) {
                    assertEquals("target file contents\n", new String(in.readAllBytes(), StandardCharsets.UTF_8));
                }
            }
        }
    }

    @RequiresBackend(SmbBackend.SAMBA)
    @Test
    @DisplayName("a link is followed below a namespace that is not the first target tried")
    void linkBelowTheNamespaceThatAnswersIsFollowed() throws Exception {
        final CIFSContext context = server().context();

        try (SmbFile file = new SmbFile(server().url(server().dfsRoot(), "failoverroot/link/target.txt"), context);
                InputStream in = file.getInputStream()) {
            assertEquals("target file contents\n", new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @RequiresBackend(SmbBackend.SAMBA)
    @ParameterizedTest
    @ValueSource(strings = { "forbidden", "elsewhere" })
    @DisplayName("a link whose target cannot be used is not answered by the share another link led to")
    void unusableLinkIsNotAnsweredByAnotherShare(final String link) throws Exception {
        // the server that does not exist is not looked for over NetBIOS
        final Properties dnsOnly = new Properties();
        dnsOnly.setProperty("jcifs.resolveOrder", "DNS");
        final CIFSContext context = server().context(dnsOnly);
        final String interlink = server().url(server().dfsRoot(), "interlink/");
        // a file of the same name as the one asked for, on the root that the first link leads to
        try (SmbFile decoy = new SmbFile(server().url("dfs2", "target.txt"), context)) {
            write(decoy, "not the file asked for");
            try {
                read(context, interlink + "target.txt");
                try (SmbFile parent = new SmbFile(interlink, context)) {
                    parent.listFiles();
                    try (SmbFile child = new SmbFile(parent, link + "/target.txt")) {
                        assertThrows(IOException.class, () -> read(child));
                        parent.listFiles();
                        try (SmbFile again = new SmbFile(interlink, context)) {
                            again.listFiles();
                        }
                        assertThrows(IOException.class, () -> read(child));
                    }
                }
            } finally {
                decoy.delete();
            }
        }
    }

    @Test
    @DisplayName("a child made before its directory was resolved keeps to the target after a reconnect")
    void childMadeBeforeItsDirectoryWasResolvedKeepsToTheTarget() throws Exception {
        final CIFSContext context = server().context();
        // on the target, a file at the path the child has on the namespace
        this.workDir = new SmbFile(server().url(server().share(), "link/"), context);
        this.workDir.mkdirs();
        try (SmbFile decoy = new SmbFile(this.workDir, "target.txt")) {
            write(decoy, "not the file asked for");
        }

        try (TcpRelay relay = relay();
                SmbFile parent = new SmbFile(root(relay) + "link/", context);
                SmbFile child = new SmbFile(parent, "target.txt")) {
            parent.listFiles();
            relay.dropConnections();
            parent.listFiles();

            assertEquals("target file contents\n", read(child));
        }
    }

    @Test
    @DisplayName("a directory below a link of another root is listed after its parent")
    void directoryBelowANestedLinkIsListed() throws Exception {
        final CIFSContext context = server().context();

        // by way of the relay, so that the namespace and the targets of its links go by different names
        try (TcpRelay relay = relay(); SmbFile interlink = new SmbFile(root(relay) + "interlink/", context)) {
            interlink.listFiles();
            try (SmbFile link = new SmbFile(interlink, "link/"); SmbFile subdir = new SmbFile(link, "subdir/")) {
                link.listFiles();

                assertEquals(List.of("inside.txt"), names(subdir));
            }
        }
    }

    @RequiresBackend(SmbBackend.SAMBA)
    @Test
    @DisplayName("a link behind other links keeps its path when a connection is lost on the way to it")
    void linkBehindOtherLinksKeepsItsPath() throws Exception {
        final CIFSContext context = server().context(quickTimeout());
        // on the target, a file at the path left over if the wrong link's length is cut off the URL
        this.workDir = new SmbFile(server().url(server().share(), "link/"), context);
        this.workDir.mkdirs();
        try (SmbFile decoy = new SmbFile(this.workDir, "target.txt")) {
            write(decoy, "not the file asked for");
        }

        try (TcpRelay relay = relay()) {
            final String url = root(relay) + "same/root/link/target.txt";
            // from here on the referrals are known
            assertEquals("target file contents\n", read(context, url));
            relay.dropConnections();
            // the client notices on its reader thread; a request sent before that does not connect again this way
            Thread.sleep(500);
            final AtomicInteger cuts = dropAtTreeConnects(relay, "dfs2");
            cuts.set(2);

            assertEquals("target file contents\n", read(context, url));
            assertTrue(cuts.get() < 2, "a tree connect should have been cut off");
        }
    }

    @RequiresBackend(SmbBackend.SAMBA)
    @Test
    @DisplayName("a link behind other links keeps its path when a connection is lost twice on the way to it")
    void linkBehindOtherLinksKeepsItsPathWhenLostTwice() throws Exception {
        // on the target, a file at the path the request has until it follows the last link
        this.workDir = new SmbFile(server().url(server().share(), "link/"), server().context());
        this.workDir.mkdirs();
        try (SmbFile decoy = new SmbFile(this.workDir, "target.txt")) {
            write(decoy, "not the file asked for");
        }

        int answered = 0;
        // whether the client has noticed the second loss when it sends the request is a race: a few answers are wanted,
        // and an attempt that fails says nothing
        for (int round = 0; round < 20 && answered < 3; round++) {
            final CIFSContext context = server().context(quickTimeout());
            try (TcpRelay relay = relay()) {
                final AtomicInteger first = new AtomicInteger();
                final AtomicBoolean second = new AtomicBoolean();
                relay.inspectMessages((fromServer, message) -> {
                    if (!fromServer && first.get() > 0 && isTreeConnectTo(message, "dfs2")) {
                        first.decrementAndGet();
                        second.set(true);
                        relay.dropConnections();
                    } else if (fromServer && isTreeConnect(message) && second.compareAndSet(true, false)) {
                        // the tree connect of the next attempt is answered, and its connection is gone right after
                        relay.closeAfterNextReply();
                    }
                });
                final String url = root(relay) + "same/root/link/target.txt";
                // from here on the referrals are known
                assertEquals("target file contents\n", read(context, url));
                relay.dropConnections();
                Thread.sleep(500);
                // a lost tree connect may be made once more at once, and then it takes two for the request to be sent again
                first.set(2);

                try {
                    // failing is allowed after two losses, another file is not
                    assertEquals("target file contents\n", read(context, url));
                    answered++;
                } catch (final IOException e) {
                    // more losses than the client retries; any other failure, such as a wrong path, is a defect
                    assertTrue(isLostConnection(e), () -> "failed for another reason: " + e);
                }
                assertFalse(first.get() == 2 || second.get(), "both connections should have been lost");
            } finally {
                context.close();
            }
        }
        assertTrue(answered > 0, "no attempt was answered");
    }

    /** A failed referral is wrapped, so the whole chain is looked at. */
    private static boolean isLostConnection(final Throwable failure) {
        for (Throwable t = failure; t != null; t = t.getCause()) {
            if (t instanceof TransportException) {
                return true;
            }
        }
        return false;
    }

    @Test
    @DisplayName("a delete cut off on the way to the target removes the file that was named")
    void deleteCutOffOnTheWayRemovesTheNamedFile() throws Exception {
        final Properties properties = quickTimeout();
        properties.setProperty("jcifs.client.attrExpirationPeriod", "0");
        final CIFSContext context = server().context(properties);
        final String name = "dfs-" + UUID.randomUUID() + ".txt";
        // on the target, a file at the path the named one has on the namespace
        this.workDir = new SmbFile(server().url(server().share(), "link/"), context);
        this.workDir.mkdirs();
        try (SmbFile other = new SmbFile(this.workDir, name); SmbFile named = new SmbFile(server().url(server().share(), name), context)) {
            write(other, "another file");
            write(named, "the file asked for");

            try (TcpRelay relay = relay(); SmbFile file = new SmbFile(root(relay) + "link/" + name, context)) {
                final AtomicInteger cuts = dropAtTreeConnects(relay, server().share());
                cuts.set(2);

                file.delete();
                assertTrue(cuts.get() < 2, "a tree connect should have been cut off");
            }

            assertTrue(other.exists(), "the other file should be left");
            assertFalse(named.exists(), "the file named should be gone");
        }
    }

    @Test
    @DisplayName("a link that cannot be used does not come to exist once its namespace is listed again")
    void unusableLinkStaysMissing() throws Exception {
        final Properties noCache = new Properties();
        noCache.setProperty("jcifs.client.attrExpirationPeriod", "0");
        final CIFSContext context = server().context(noCache);

        try (SmbFile namespace = new SmbFile(server().url(server().dfsRoot()), context)) {
            namespace.list();
            try (SmbFile link = new SmbFile(namespace, "broken/")) {
                assertThrows(SmbException.class, link::exists);
                namespace.list();

                assertThrows(SmbException.class, link::exists);
            }
        }
    }

    private static void write(final SmbFile file, final String content) throws IOException {
        try (OutputStream out = file.getOutputStream()) {
            out.write(content.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static String read(final SmbFile file) throws IOException {
        try (InputStream in = file.getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /** A relay the links of the fixture lead back to. */
    private static TcpRelay relay() throws IOException {
        // "localhost" is the loopback interface; a computer name is not
        return "localhost".equals(server().host()) ? TcpRelay.to(server().host(), server().port())
                : TcpRelay.onAllInterfaces(server().host(), server().port());
    }

    private String root(final TcpRelay relay) {
        return "smb://" + relay.host() + ":" + relay.port() + "/" + server().dfsRoot() + "/";
    }

    /** A child as a walk of the parent finds it: it starts out on the parent's connection. */
    private static SmbFile child(final SmbFile parent, final String name) throws IOException {
        return Arrays.stream(parent.listFiles()).filter(f -> name.equals(f.getName())).findFirst().orElseThrow();
    }

    private static List<String> names(final SmbFile dir) throws IOException {
        return Arrays.stream(dir.listFiles()).map(SmbFile::getName).toList();
    }

    /** Once armed, cuts that connection of the relay as the next listing of a share's root is asked for. */
    private static AtomicBoolean dropDuringAListing(final TcpRelay relay, final int connection) {
        final AtomicBoolean armed = new AtomicBoolean();
        relay.inspectMessages((fromServer, message) -> {
            if (!fromServer && isCreateOf(message, "") && armed.compareAndSet(true, false)) {
                relay.dropConnection(connection);
            }
        });
        return armed;
    }

    /* A connection cut off during a tree connect is noticed only when the reply times out. */
    private static Properties quickTimeout() {
        final Properties properties = new Properties();
        properties.setProperty("jcifs.client.responseTimeout", "3000");
        // room for a request to be sent again after two losses
        properties.setProperty("jcifs.client.maxRequestRetries", "3");
        return properties;
    }

    /**
     * Cuts the relay's connections at as many tree connects to that share as the returned count is set to. A lost tree
     * connect may be made once more at once, and then it takes two in a row for the request to be sent again.
     */
    private static AtomicInteger dropAtTreeConnects(final TcpRelay relay, final String share) {
        final AtomicInteger cuts = new AtomicInteger();
        relay.inspectMessages((fromServer, message) -> {
            if (!fromServer && cuts.get() > 0 && isTreeConnectTo(message, share)) {
                cuts.decrementAndGet();
                relay.dropConnections();
            }
        });
        return cuts;
    }

    private static boolean isTreeConnect(final byte[] message) {
        return (message[0] & 0xFF) == 0xFE && message[12] == SMB2_TREE_CONNECT;
    }

    private static boolean isTreeConnectTo(final byte[] message, final String share) {
        if (!isTreeConnect(message)) {
            return false;
        }
        // PathOffset and PathLength of the request, which follows the 64 byte header
        final int offset = (message[68] & 0xFF) | (message[69] & 0xFF) << 8;
        final int length = (message[70] & 0xFF) | (message[71] & 0xFF) << 8;
        // the client upper-cases the share it asks for
        final String path = new String(message, offset, length, StandardCharsets.UTF_16LE);
        return path.toUpperCase(Locale.ROOT).endsWith("\\" + share.toUpperCase(Locale.ROOT));
    }

    private static boolean isCreate(final byte[] message) {
        return (message[0] & 0xFF) == 0xFE && message[12] == SMB2_CREATE;
    }

    private static boolean isCreateOf(final byte[] message, final String name) {
        return isCreate(message) && name.equals(createName(message));
    }

    private static String createName(final byte[] message) {
        // NameOffset and NameLength of the request, which follows the 64 byte header
        final int offset = (message[108] & 0xFF) | (message[109] & 0xFF) << 8;
        final int length = (message[110] & 0xFF) | (message[111] & 0xFF) << 8;
        return new String(message, offset, length, StandardCharsets.UTF_16LE);
    }

    private static String read(final CIFSContext context, final String url) throws Exception {
        try (SmbFile file = new SmbFile(url, context); InputStream in = file.getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
