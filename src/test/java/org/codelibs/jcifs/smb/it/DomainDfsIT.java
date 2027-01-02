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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.NtlmPasswordAuthenticator;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb1.LegacySambaIT;
import org.codelibs.jcifs.smb1.NtlmPasswordAuthentication;
import org.codelibs.jcifs.smb1.SmbFileInputStream;
import org.codelibs.jcifs.smb1.SmbFileOutputStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * Domain-based DFS, against a Samba domain controller and a member server. A referral names a host but no port, so both
 * are reached on port 445 at their own addresses, which an LMHOSTS file gives the names that the referrals use.
 *
 * <p>
 * "dfs" is a namespace root on the domain controller. "corp" is one on the member server, of which the domain controller
 * only tells where it is, as a Windows domain controller does for a root that it does not host.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class DomainDfsIT extends AbstractSmbIT {

    private static final String USER = "testuser1";
    private static final String PASSWORD = "Public-Fixture-Not-A-Secret-1!";

    private static final String ON_DC = "in the share on the domain controller";
    private static final String ON_MEMBER = "target file contents";
    /** The scenario of the legacy client that walks into a link from a listing of its root. */
    private static final String WALK = "walk";
    /** The scenario of the legacy client that changes what is in a namespace root. */
    private static final String WRITE = "write";

    private static Network network;
    private static GenericContainer<?> domainController;
    private static GenericContainer<?> member;
    private static Path lmhosts;

    @BeforeAll
    static void startDomain() throws Exception {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the domain");
            Assumptions.abort("no Docker daemon is available to start the domain");
        }
        network = Network.newNetwork();
        domainController = new GenericContainer<>(
                new ImageFromDockerfile("jcifs-it-samba-dc:test", false).withFileFromPath(".", Path.of("build_helpers", "samba-dc")))
                        .withNetwork(network)
                        // Samba answers a referral only for a path that starts with one of its own names
                        .withNetworkAliases("dc1.jcifs.test", "jcifs.test", "jcifs")
                        .withExposedPorts(445)
                        .withEnv("SMB_NTLM_AUTH", "ntlmv2-only")
                        .withEnv("SMB_DFS_MEMBER", "fs.jcifs.test")
                        .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        domainController.start();
        // Docker routes to the containers' own addresses on Linux, and not from the host of Docker Desktop
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(address(domainController), 445), 5000);
        } catch (final IOException e) {
            assertFalse(SmbServerResolver.required(), "the domain controller cannot be reached at its own address: " + e);
            Assumptions.abort("the containers cannot be reached at their own addresses: " + e);
        }

        member = new GenericContainer<>(
                new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", Path.of("build_helpers", "samba")))
                        .withNetwork(network)
                        .withNetworkAliases("fs.jcifs.test")
                        .withExposedPorts(445)
                        .withCopyToContainer(Transferable.of(memberConfiguration()), "/etc/samba/smb.conf")
                        .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        member.start();
        final ExecResult result = member.execInContainer("sh", "-c",
                "mkdir -p /srv/corp/plaindir /srv/corp/nested /srv/share/guarded && chmod -R 0777 /srv/corp /srv/share/guarded"
                        + " && echo 'in the root target' >/srv/corp/rootfile.txt"
                        + " && echo 'in a plain directory' >/srv/corp/plaindir/file.txt"
                        + " && echo 'behind a link' >/srv/share/guarded/kept.txt" + " && ln -s 'msdfs:fs.jcifs.test\\share' /srv/corp/link"
                        + " && ln -s 'msdfs:fs.jcifs.test\\share\\guarded' /srv/corp/nested/inner");
        assertEquals(0, result.getExitCode(), result.getStderr());

        lmhosts = Files.createTempFile("lmhosts", null);
        final String dc = address(domainController);
        Files.writeString(lmhosts, String.join("\n", dc + " jcifs.test", dc + " jcifs", dc + " dc1.jcifs.test", dc + " dc1",
                address(member) + " fs.jcifs.test", ""));
    }

    @AfterAll
    static void stopDomain() throws IOException {
        if (member != null) {
            member.stop();
            member = null;
        }
        if (domainController != null) {
            domainController.stop();
            domainController = null;
        }
        if (network != null) {
            network.close();
            network = null;
        }
        if (lmhosts != null) {
            Files.delete(lmhosts);
            lmhosts = null;
        }
    }

    @ParameterizedTest(name = "{0} as {1}")
    @CsvSource({ "jcifs.test, JCIFS.TEST", "jcifs, JCIFS" })
    @DisplayName("the links of a namespace root on the domain controller are followed")
    void linksOfARootOnTheDomainController(final String domain, final String userDomain) throws Exception {
        final CIFSContext context = context(userDomain);

        assertEquals(ON_DC, read("smb://" + domain + "/dfs/link/on-dc.txt", context));
        assertEquals(ON_MEMBER, read("smb://" + domain + "/dfs/remote/target.txt", context));
    }

    @ParameterizedTest(name = "{0} as {1}")
    @CsvSource({ "jcifs.test, JCIFS.TEST", "jcifs, JCIFS" })
    @DisplayName("a link of a namespace root on a member server is followed")
    void linkOfARootOnAMemberServer(final String domain, final String userDomain) throws Exception {
        assertEquals(ON_MEMBER, read("smb://" + domain + "/corp/link/target.txt", context(userDomain)));
    }

    @ParameterizedTest(name = "{0} as {1}")
    @CsvSource({ "jcifs.test, JCIFS.TEST", "jcifs, JCIFS" })
    @DisplayName("what is in the root target itself is reached on a member server")
    void whatIsInTheRootTargetOfAMemberServer(final String domain, final String userDomain) throws Exception {
        final CIFSContext context = context(userDomain);
        final String root = "smb://" + domain + "/corp/";

        assertEquals("in the root target", read(root + "rootfile.txt", context));
        assertEquals("in a plain directory", read(root + "plaindir/file.txt", context));
        try (SmbFile dir = new SmbFile(root + "plaindir/", context)) {
            assertEquals(List.of("file.txt"), Arrays.asList(dir.list()));
        }
    }

    @Test
    @DisplayName("the entries of a listing of a namespace root on a member server are used after the referrals expired")
    void listedFromARootOnAMemberServer() throws Exception {
        final Properties shortLived = new Properties();
        shortLived.setProperty("jcifs.client.dfs.ttl", "1");
        final CIFSContext context = context("JCIFS.TEST", shortLived);

        try (SmbFile root = new SmbFile("smb://jcifs.test/corp/", context)) {
            final SmbFile[] entries = root.listFiles();
            Thread.sleep(1500);

            final List<String> names = new ArrayList<>();
            for (final SmbFile entry : entries) {
                try (entry) {
                    names.add(entry.getName());
                    if ("link/".equals(entry.getName())) {
                        assertTrue(Arrays.asList(entry.list()).contains("target.txt"));
                    } else if ("rootfile.txt".equals(entry.getName())) {
                        try (InputStream in = entry.getInputStream()) {
                            assertEquals("in the root target", new String(in.readAllBytes(), StandardCharsets.UTF_8).trim());
                        }
                    }
                }
            }
            assertTrue(names.containsAll(List.of("rootfile.txt", "plaindir/", "link/")), names.toString());
        }
        assertEquals(ON_MEMBER, read("smb://jcifs.test/corp/link/target.txt", context));
        assertEquals("in the root target", read("smb://jcifs.test/corp/rootfile.txt", context));
    }

    @Test
    @DisplayName("a file in the root target of a member server is written, renamed and deleted")
    void writesToTheRootTargetOfAMemberServer() throws Exception {
        final CIFSContext context = context("JCIFS.TEST");
        final String dir = "smb://jcifs.test/corp/plaindir/";

        try (SmbFile file = new SmbFile(dir + "written.txt", context); SmbFile renamed = new SmbFile(dir + "renamed.txt", context)) {
            try (OutputStream out = file.getOutputStream()) {
                out.write('x');
            }
            file.renameTo(renamed);
            assertEquals("x", read(renamed.getURL().toString(), context));
            renamed.delete();
        }
        try (SmbFile left = new SmbFile(dir, context)) {
            assertEquals(List.of("file.txt"), Arrays.asList(left.list()));
        }
    }

    @ParameterizedTest
    // a link itself, and a directory with a link in it
    @ValueSource(strings = { "link", "nested/" })
    @DisplayName("delete() does not reach through a link of a namespace root on a member server")
    void linkOfARootOnAMemberServerIsNotDeletedThrough(final String name) throws Exception {
        final CIFSContext context = context("JCIFS.TEST");

        try (SmbFile named = new SmbFile("smb://jcifs.test/corp/" + name, context)) {
            assertThrows(SmbException.class, named::delete);
        }
        assertEquals(ON_MEMBER, read("smb://jcifs.test/corp/link/target.txt", context));
        assertEquals("behind a link", read("smb://jcifs.test/corp/nested/inner/kept.txt", context));
    }

    @ParameterizedTest(name = "{0} as {1}")
    @CsvSource({ "jcifs.test, JCIFS.TEST", "jcifs, JCIFS" })
    @DisplayName("sysvol is read by the name of the domain")
    void sysvol(final String domain, final String userDomain) throws Exception {
        assertEquals("logon script", read("smb://" + domain + "/sysvol/jcifs.test/scripts/logon.cmd", context(userDomain)));
    }

    @ParameterizedTest(name = "{0} as {1}")
    @CsvSource({ "jcifs.test, JCIFS.TEST", "jcifs, JCIFS" })
    @DisplayName("the legacy client follows the links of a namespace root on the domain controller")
    void legacyLinksOfARootOnTheDomainController(final String domain, final String userDomain) throws Exception {
        runLegacyClient(userDomain, domain + "/dfs/link/on-dc.txt", ON_DC, domain + "/dfs/remote/target.txt", ON_MEMBER);
    }

    @ParameterizedTest(name = "{0} as {1}")
    @CsvSource({ "jcifs.test, JCIFS.TEST", "jcifs, JCIFS" })
    @DisplayName("the legacy client reaches a namespace root on a member server and its link")
    void legacyRootOnAMemberServer(final String domain, final String userDomain) throws Exception {
        runLegacyClient(userDomain, domain + "/corp/rootfile.txt", "in the root target", domain + "/corp/plaindir/file.txt",
                "in a plain directory", domain + "/corp/link/target.txt", ON_MEMBER, domain + "/sysvol/jcifs.test/scripts/logon.cmd",
                "logon script");
    }

    @ParameterizedTest
    // the namespace on the domain controller, and the one on the member server, with a file behind the link of each
    @CsvSource({ "dfs, link/on-dc.txt, " + ON_DC, "corp, link/target.txt, " + ON_MEMBER })
    @DisplayName("the legacy client writes in a namespace root and deletes through no link")
    void legacyWritesInARoot(final String namespace, final String behindLink, final String content) throws Exception {
        runLegacyClient("JCIFS.TEST", WRITE, namespace, behindLink, content);
    }

    @Test
    @DisplayName("the legacy client does not take the referral of a link for that of the root it is in")
    void legacyLinkEnteredAfterTheRootReferralExpired() throws Exception {
        runLegacyClient("JCIFS.TEST", WALK);
    }

    private static void runLegacyClient(final String userDomain, final String... scenario) throws Exception {
        // it speaks SMB1 only, in a JVM that no pin reaches, and the servers here are the same under every pin
        Assumptions.assumeTrue(server().pinnedDialect() == null,
                "the legacy client speaks SMB1 whatever the pin, so this would repeat the unpinned run");
        final List<String> args = new ArrayList<>(List.of(userDomain));
        args.addAll(List.of(scenario));
        LegacySambaIT.runClientAt(address(domainController) + ":445", LegacyClient.class, LegacySambaIT.DEFAULTS,
                List.of("-Djcifs.netbios.lmhosts=" + lmhosts, "-Djcifs.resolveOrder=LMHOSTS,DNS",
                        // short for the walk only, which waits for a referral to be no longer kept
                        "-Djcifs.client.dfs.ttl=" + (WALK.equals(scenario[0]) ? 1 : 300)),
                args.toArray(new String[0]));
    }

    /** The smb.conf of the member server: that of the fixture, with a namespace root that answers to the domain's names. */
    private static String memberConfiguration() throws IOException {
        final String base = Files.readString(Path.of("build_helpers", "samba", "smb.conf"));
        final String floor = "server min protocol = SMB2_02";
        assertTrue(base.contains(floor), "smb.conf no longer contains: " + floor);
        // SMB1 for the legacy client
        return base.replace(floor, "server min protocol = NT1\n   netbios aliases = jcifs jcifs.test")
                + "\n[corp]\n   path = /srv/corp\n   read only = no\n   msdfs root = yes\n";
    }

    private static String address(final GenericContainer<?> container) {
        return container.getContainerInfo().getNetworkSettings().getNetworks().values().iterator().next().getIpAddress();
    }

    private static CIFSContext context(final String userDomain) throws IOException {
        return context(userDomain, new Properties());
    }

    private static CIFSContext context(final String userDomain, final Properties props) throws IOException {
        props.setProperty("jcifs.netbios.lmhosts", lmhosts.toString());
        props.setProperty("jcifs.resolveOrder", "LMHOSTS,DNS");
        return server().context(props).withCredentials(new NtlmPasswordAuthenticator(userDomain, USER, PASSWORD));
    }

    private static String read(final String url, final CIFSContext context) throws IOException {
        try (SmbFile file = new SmbFile(url, context); InputStream in = file.getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
        }
    }

    /** The legacy client. */
    public static final class LegacyClient {

        /**
         * @param args server, share, user, password, domain of the user, and then {@link DomainDfsIT#WALK}, pairs of a
         *            path and what the file holds, or {@link DomainDfsIT#WRITE} with a namespace, the path of a file
         *            behind a link in it and what that file holds
         */
        public static void main(final String[] args) {
            abortIfStillRunningAfter(Duration.ofSeconds(30), Thread.currentThread());
            try {
                final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication(args[4], args[2], args[3]);
                if (WALK.equals(args[5])) {
                    walk(auth);
                } else if (WRITE.equals(args[5])) {
                    write(auth, args[6], args[7], args[8]);
                } else {
                    for (int i = 5; i < args.length; i += 2) {
                        assertContent(args[i + 1], args[i], auth);
                    }
                }
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }

        /* An entry of a listing stays on the tree of its directory, and is first resolved when it is used. */
        private static void walk(final NtlmPasswordAuthentication auth) throws Exception {
            final org.codelibs.jcifs.smb1.SmbFile[] entries =
                    new org.codelibs.jcifs.smb1.SmbFile("smb1://jcifs.test/dfs/", auth).listFiles();
            // until the referral of the root is no longer kept
            Thread.sleep(1500);
            final org.codelibs.jcifs.smb1.SmbFile link =
                    Arrays.stream(entries).filter(entry -> "link/".equals(entry.getName())).findFirst().orElseThrow();
            assertTrue(Arrays.asList(link.list()).contains("on-dc.txt"));

            assertContent(ON_MEMBER, "jcifs.test/dfs/remote/target.txt", auth);
        }

        private static void write(final NtlmPasswordAuthentication auth, final String namespace, final String behindLink,
                final String content) throws Exception {
            final String root = "smb1://jcifs.test/" + namespace + "/";
            final org.codelibs.jcifs.smb1.SmbFile dir = new org.codelibs.jcifs.smb1.SmbFile(root + "written/", auth);
            dir.mkdir();
            final org.codelibs.jcifs.smb1.SmbFile file = new org.codelibs.jcifs.smb1.SmbFile(dir, "new.txt");
            try (OutputStream out = new SmbFileOutputStream(file)) {
                out.write('x');
            }
            file.renameTo(new org.codelibs.jcifs.smb1.SmbFile(dir, "renamed.txt"));
            assertContent("x", "jcifs.test/" + namespace + "/written/renamed.txt", auth);
            // the file first: Samba 4.15 does not list a directory below a namespace root for this client, which
            // delete() of a directory needs to remove what is in it
            new org.codelibs.jcifs.smb1.SmbFile(dir, "renamed.txt").delete();
            dir.delete();
            assertFalse(dir.exists());

            // a link itself, and a directory with a link in it
            for (final String name : new String[] { "link", "link/", "nested/" }) {
                final org.codelibs.jcifs.smb1.SmbFile named = new org.codelibs.jcifs.smb1.SmbFile(root + name, auth);
                assertThrows(org.codelibs.jcifs.smb1.SmbException.class, named::delete, name);
            }
            assertContent("behind a link", "jcifs.test/" + namespace + "/nested/inner/kept.txt", auth);
            assertContent(content, "jcifs.test/" + namespace + "/" + behindLink, auth);
        }

        private static void assertContent(final String expected, final String path, final NtlmPasswordAuthentication auth)
                throws IOException {
            try (InputStream in = new SmbFileInputStream(new org.codelibs.jcifs.smb1.SmbFile("smb1://" + path, auth))) {
                assertEquals(expected, new String(in.readAllBytes(), StandardCharsets.UTF_8).trim(), path);
            }
        }

        /* A client that follows a referral for ever does not get to report it. */
        private static void abortIfStillRunningAfter(final Duration limit, final Thread client) {
            final Thread watchdog = new Thread(() -> {
                try {
                    Thread.sleep(limit.toMillis());
                } catch (final InterruptedException e) {
                    return;
                }
                System.out.println("the client was still running after " + limit + ", at");
                for (final StackTraceElement frame : client.getStackTrace()) {
                    System.out.println("    " + frame);
                }
                System.out.flush();
                Runtime.getRuntime().halt(2);
            });
            watchdog.setDaemon(true);
            watchdog.start();
        }
    }
}
