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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.NameServiceClient;
import org.codelibs.jcifs.smb.it.AbstractSmbIT;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb1.netbios.NbtAddress;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

import com.github.dockerjava.api.model.ContainerNetwork;

/**
 * The NetBIOS name service, through which both clients find a server by its NetBIOS name.
 *
 * <p>
 * It is spoken to UDP port 137 of an address, so it needs the server's own address rather than a published port: that
 * of a container running nmbd, which is also a WINS server.
 * </p>
 *
 * <p>
 * The Windows server of CI is the machine the tests run on, and its NetBIOS over TCP/IP does not answer that machine
 * itself, on any of its addresses, with the firewall off or as a WINS server. Run once through a relay on another
 * address, these tests passed against it except those that need a name server to say that a name does not exist.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
class NetbiosNameServiceIT extends AbstractSmbIT {

    /** A name of this run's own: broadcasts reach every container of the bridge, which can include another run's. */
    private static final String SAMBA_NAME = "JCIFS" + UUID.randomUUID().toString().substring(0, 8).toUpperCase(Locale.ROOT);
    /** A name nothing registers. */
    private static final String MISSING_NAME = "JCIFSNOSUCH";
    /** An address reserved for documentation, so nothing answers there. */
    private static final String DEAD_SERVER = "192.0.2.1";
    /** Sending to an IPv6 address fails from a socket that is bound to an IPv4 one. */
    private static final String UNSENDABLE_SERVER = "::1";
    /** What the tests wait for a reply that does not come. */
    private static final String RETRY_TIMEOUT = "1000";
    /** Long enough that a lookup which waits it out is told apart from one which does not. */
    private static final int LONG_RETRY_TIMEOUT = 5000;

    private static GenericContainer<?> samba;

    private static String name;
    private static String ip;
    private static String broadcast;
    /** The addresses the server may give for its name. */
    private static List<String> addresses;

    @BeforeAll
    static void startServer() throws Exception {
        startSamba();
        awaitName(Map.of("jcifs.resolveOrder", "WINS", "jcifs.netbios.wins", ip));
        // nmbd answers broadcasts for its name some seconds after it does queries sent to it
        awaitName(Map.of("jcifs.resolveOrder", "BCAST", "jcifs.netbios.baddr", broadcast));
    }

    private static void startSamba() throws Exception {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the server");
            Assumptions.abort("no Docker daemon is available to start the server");
        }
        final Path context = Path.of("build_helpers", "samba");
        final String floor = "server min protocol = SMB2_02";
        final String base = Files.readString(context.resolve("smb.conf"));
        assertTrue(base.contains(floor), "smb.conf no longer contains: " + floor);
        // SMB1 for the legacy client; and nmbd is not to ask DNS for a name it does not know
        final String conf = base.replace(floor, "server min protocol = NT1\n   ntlm auth = ntlmv1-permitted\n   netbios name = "
                + SAMBA_NAME + "\n   wins support = yes\n   dns proxy = no");
        samba = new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withCopyToContainer(Transferable.of(conf), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        samba.start();
        final ContainerNetwork network = samba.getContainerInfo().getNetworkSettings().getNetworks().values().iterator().next();
        ip = network.getIpAddress();
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(ip, 445), 5000);
        } catch (final IOException e) {
            // Docker Desktop runs containers in a virtual machine, whose network the host has no route into
            assertFalse(SmbServerResolver.required(), "the container's address " + ip + " is not reachable from this host: " + e);
            Assumptions.abort("the container's address " + ip + " is not reachable from this host: " + e);
        }
        final ExecResult nmbd = samba.execInContainer("nmbd", "--daemon");
        assertEquals(0, nmbd.getExitCode(), nmbd.getStderr());
        name = SAMBA_NAME;
        addresses = List.of(ip);
        final byte[] bits = InetAddress.getByName(ip).getAddress();
        for (int bit = network.getIpPrefixLen(); bit < 32; bit++) {
            bits[bit / 8] |= (byte) (0x80 >>> bit % 8);
        }
        broadcast = InetAddress.getByAddress(bits).getHostAddress();
    }

    /** Waits until the server answers for its name, which nmbd does not do as soon as it has started. */
    private static void awaitName(final Map<String, String> settings) throws Exception {
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        for (;;) {
            try {
                // a new context each time: a failed lookup is remembered
                context(settings).getNameServiceClient().getByName(name);
                return;
            } catch (final UnknownHostException e) {
                if (System.nanoTime() > deadline) {
                    throw e;
                }
                Thread.sleep(200);
            }
        }
    }

    @AfterAll
    static void stopServer() {
        if (samba != null) {
            samba.stop();
            samba = null;
        }
    }

    private static CIFSContext context(final Map<String, String> settings) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.netbios.retryTimeout", RETRY_TIMEOUT);
        props.putAll(settings);
        return server().context(props);
    }

    private static CIFSContext wins(final String servers) throws Exception {
        return context(Map.of("jcifs.resolveOrder", "WINS", "jcifs.netbios.wins", servers));
    }

    @Test
    @DisplayName("a node status request lists the names of a server")
    void nodeStatus() throws Exception {
        final String names = Arrays.toString(context(Map.of()).getNameServiceClient().getNbtAllByAddress(ip));

        assertTrue(names.contains(name + "<20>"), names);
    }

    @Test
    @DisplayName("a name query sent to a server gives its address")
    void unicastNameQuery() throws Exception {
        final String answer =
                context(Map.of()).getNameServiceClient().getNbtByName(name, 0x20, null, InetAddress.getByName(ip)).getHostAddress();

        assertTrue(addresses.contains(answer), answer);
    }

    @Test
    @DisplayName("a broadcast name query finds a server")
    void broadcastNameQuery() throws Exception {
        final CIFSContext context = context(Map.of("jcifs.resolveOrder", "BCAST", "jcifs.netbios.baddr", broadcast));

        final String answer = context.getNameServiceClient().getByName(name).getHostAddress();

        assertTrue(addresses.contains(answer), answer);
    }

    @Test
    @DisplayName("a file is read from a server named by its NetBIOS name, which WINS resolves")
    void readByNetbiosName() throws Exception {
        final String url = "smb://" + name + "/" + server().share() + "/target.txt";

        try (org.codelibs.jcifs.smb.impl.SmbFile file = new org.codelibs.jcifs.smb.impl.SmbFile(url, wins(ip));
                InputStream in = file.getInputStream()) {
            assertEquals("target file contents\n", new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @Test
    @DisplayName("the second WINS server is asked when the first does not answer")
    void winsFailover() throws Exception {
        final NameServiceClient client = wins(DEAD_SERVER + "," + ip).getNameServiceClient();

        final String answer = client.getByName(name).getHostAddress();

        assertTrue(addresses.contains(answer), answer);
    }

    @Test
    @DisplayName("the second WINS server is asked when the caller itself names the first")
    void winsFailoverFromANamedServer() throws Exception {
        final NameServiceClient client = wins(DEAD_SERVER + "," + ip).getNameServiceClient();

        // an InetAddress of the caller's own, equal to the configured one and not the same object
        final String answer = client.getNbtByName(name, 0x20, null, InetAddress.getByName(DEAD_SERVER)).getHostAddress();

        assertTrue(addresses.contains(answer), answer);
    }

    @Test
    @DisplayName("the second WINS server is asked when nothing can be sent to the first")
    void winsFailoverWhenTheFirstCannotBeSentTo() throws Exception {
        final NameServiceClient client = context(Map.of("jcifs.resolveOrder", "WINS", "jcifs.netbios.wins", UNSENDABLE_SERVER + "," + ip,
                "jcifs.netbios.laddr", localAddress())).getNameServiceClient();

        final String answer = client.getByName(name).getHostAddress();

        assertTrue(addresses.contains(answer), answer);
    }

    @Test
    @DisplayName("the node status of a WINS server that does not answer is not that of another one")
    void nodeStatusDoesNotFailOver() throws Exception {
        final NameServiceClient client = wins(DEAD_SERVER + "," + ip).getNameServiceClient();

        assertThrows(UnknownHostException.class, () -> client.getNbtAllByAddress(DEAD_SERVER));
    }

    @Test
    @DisplayName("a WINS server's reply that there is no such name is not waited out")
    void missingName() throws Exception {
        final NameServiceClient client = context(Map.of("jcifs.resolveOrder", "WINS", "jcifs.netbios.wins", ip,
                "jcifs.netbios.retryTimeout", String.valueOf(LONG_RETRY_TIMEOUT))).getNameServiceClient();

        final long start = System.nanoTime();
        assertThrows(UnknownHostException.class, () -> client.getByName(MISSING_NAME));
        final long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

        assertTrue(millis < LONG_RETRY_TIMEOUT / 2, "the lookup took " + millis + " ms");
    }

    @Test
    @DisplayName("the legacy client does node status, name queries and WINS lookups")
    void legacyLookups() throws Exception {
        // the Windows server of CI takes no SMB1, so there the legacy client can only look the name up
        final String read = server().backend() == SmbBackend.SAMBA ? "read" : "lookups only";
        runLegacyClient(List.of("-Djcifs.resolveOrder=WINS", "-Djcifs.netbios.wins=" + ip), "lookups", read);
    }

    @Test
    @DisplayName("the legacy client finds a server by broadcast")
    void legacyBroadcastNameQuery() throws Exception {
        runLegacyClient(List.of("-Djcifs.resolveOrder=BCAST", "-Djcifs.netbios.baddr=" + broadcast), "resolve");
    }

    @Test
    @DisplayName("the legacy client asks the second WINS server when the first does not answer")
    void legacyWinsFailover() throws Exception {
        runLegacyClient(List.of("-Djcifs.resolveOrder=WINS", "-Djcifs.netbios.wins=" + DEAD_SERVER + "," + ip), "failover");
    }

    @Test
    @DisplayName("the legacy client does so too when the caller names the first server")
    void legacyWinsFailoverFromANamedServer() throws Exception {
        runLegacyClient(List.of("-Djcifs.resolveOrder=WINS", "-Djcifs.netbios.wins=" + DEAD_SERVER + "," + ip),
                "failover from a named server");
    }

    @Test
    @DisplayName("the legacy client does so too when nothing can be sent to the first server")
    void legacyWinsFailoverWhenTheFirstCannotBeSentTo() throws Exception {
        runLegacyClient(List.of("-Djcifs.resolveOrder=WINS", "-Djcifs.netbios.wins=" + UNSENDABLE_SERVER + "," + ip,
                "-Djcifs.netbios.laddr=" + localAddress()), "resolve");
    }

    @Test
    @DisplayName("nor does the legacy client take another server's node status for it")
    void legacyNodeStatusDoesNotFailOver() throws Exception {
        runLegacyClient(List.of("-Djcifs.resolveOrder=WINS", "-Djcifs.netbios.wins=" + DEAD_SERVER + "," + ip), "dead status");
    }

    @Test
    @DisplayName("the legacy client does not wait out a WINS server's reply that there is no such name")
    void legacyMissingName() throws Exception {
        runLegacyClient(
                List.of("-Djcifs.resolveOrder=WINS", "-Djcifs.netbios.wins=" + ip, "-Djcifs.netbios.retryTimeout=" + LONG_RETRY_TIMEOUT),
                "missing");
    }

    /** The address of this host on the way to the server, which is an IPv4 one. */
    private static String localAddress() throws IOException {
        try (DatagramSocket probe = new DatagramSocket()) {
            probe.connect(InetAddress.getByName(ip), 137);
            return probe.getLocalAddress().getHostAddress();
        }
    }

    private static void runLegacyClient(final List<String> settings, final String... args) throws Exception {
        // no dialect pin reaches the JVM the legacy client runs in, so a pinned run would only repeat the tests
        Assumptions.assumeTrue(server().pinnedDialect() == null, "the legacy client does not follow the pinned dialect");
        final List<String> vmOptions = new ArrayList<>();
        vmOptions.add("-Djcifs.netbios.retryTimeout=" + RETRY_TIMEOUT);
        vmOptions.addAll(settings);
        final List<String> arguments = new ArrayList<>(List.of(name, ip, String.join(",", addresses)));
        arguments.addAll(List.of(args));
        LegacySambaIT.runClientAt(ip, Client.class, LegacySambaIT.DEFAULTS, vmOptions, arguments.toArray(String[]::new));
    }

    /** The legacy client. */
    public static final class Client {

        /**
         * @param args server, share, user, password, the server's NetBIOS name, the address to ask, the addresses it
         *            may have, what to do and, for "lookups", whether to read a file as well
         */
        public static void main(final String[] args) {
            try {
                final String name = args[4];
                final String ip = args[5];
                final List<String> addresses = Arrays.asList(args[6].split(","));
                switch (args[7]) {
                case "lookups" -> {
                    final String names = Arrays.toString(NbtAddress.getAllByAddress(ip));
                    require(names.contains(name + "<20>"), names);
                    final String answer = NbtAddress.getByName(name, 0x20, null, InetAddress.getByName(ip)).getHostAddress();
                    require(addresses.contains(answer), answer);
                    resolve(name, addresses);
                    if ("read".equals(args[8])) {
                        final SmbFile file = new SmbFile("smb1://" + name + "/" + args[1] + "/target.txt",
                                new NtlmPasswordAuthentication("", args[2], args[3]));
                        try (InputStream in = new SmbFileInputStream(file)) {
                            final String contents = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                            require("target file contents\n".equals(contents), contents);
                        }
                    }
                }
                case "resolve" -> resolve(name, addresses);
                case "failover" -> resolve(name, addresses);
                case "failover from a named server" -> {
                    // an InetAddress of the caller's own, equal to the configured one and not the same object
                    final String answer = NbtAddress.getByName(name, 0x20, null, InetAddress.getByName(DEAD_SERVER)).getHostAddress();
                    require(addresses.contains(answer), answer);
                }
                case "dead status" -> {
                    try {
                        final String names = Arrays.toString(NbtAddress.getAllByAddress(DEAD_SERVER));
                        throw new AssertionError("node status of a server that does not answer: " + names);
                    } catch (final UnknownHostException expected) {
                        // no other server's names
                    }
                }
                case "missing" -> {
                    resolve(name, addresses);
                    final long start = System.nanoTime();
                    try {
                        throw new AssertionError("found " + UniAddress.getByName(MISSING_NAME));
                    } catch (final UnknownHostException expected) {
                        final long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
                        require(millis < LONG_RETRY_TIMEOUT / 2, "the lookup took " + millis + " ms");
                    }
                }
                default -> throw new IllegalArgumentException(args[7]);
                }
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }

        private static void resolve(final String name, final List<String> addresses) throws UnknownHostException {
            final String answer = UniAddress.getByName(name).getHostAddress();
            require(addresses.contains(answer), answer);
        }

        private static void require(final boolean condition, final String message) {
            if (!condition) {
                throw new AssertionError(message);
            }
        }
    }
}
