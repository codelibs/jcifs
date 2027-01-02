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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import org.codelibs.jcifs.smb.it.AbstractSmbIT;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * An SMB1 server for the tests of the legacy classes, and a way to run their client in a JVM of its own.
 *
 * <p>
 * The legacy classes read their settings once for the whole JVM, so a client in this JVM would run with whatever the
 * test class that came first left behind. A client of its own runs with exactly the settings the test names, and with
 * the defaults for all others.
 * </p>
 */
public abstract class LegacySambaIT extends AbstractSmbIT {

    /** The plain share with alternate data streams. */
    static final String STREAMS_SHARE = "legacy-streams";

    /** Extended security, signing only if the server requires it: nothing configured. */
    public static final String DEFAULTS = "defaults";
    /** Extended security with signed messages. */
    static final String SIGNED = "signed";
    /** The NTLM logon without SPNEGO, which cannot sign. */
    static final String NO_EXTENDED_SECURITY = "no-extended-security";

    static GenericContainer<?> samba;

    @BeforeAll
    static void startServer() throws IOException {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the SMB1 server");
            Assumptions.abort("no Docker daemon is available to start the SMB1 server");
        }
        // no dialect pin reaches the JVM the legacy client runs in, so a pinned run would only repeat the tests
        Assumptions.assumeTrue(server().pinnedDialect() == null, "the legacy client does not follow the pinned dialect");
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        final String conf = replace(
                replace(base, "server min protocol = SMB2_02",
                        "server min protocol = NT1\n   ntlm auth = ntlmv1-permitted\n   mangled names = no"),
                "server signing = mandatory", "server signing = auto")
                // the plain share again, with alternate data streams, which is what a ":" in a name addresses
                + "\n[" + STREAMS_SHARE + "]\n   path = /srv/share\n   read only = no\n   vfs objects = streams_xattr\n"
                + "   valid users = testuser1, testuser2\n";
        samba = new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withTmpFs(SmbServerResolver.SMALL_VOLUME)
                // the server the DFS links point at, which the client reaches on the port of its URL
                .withEnv("SMB_DFS_TARGET_HOST", DockerClientFactory.instance().dockerHostIpAddress())
                .withCopyToContainer(Transferable.of(conf), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        samba.start();
    }

    private static String replace(final String text, final String from, final String to) {
        assertTrue(text.contains(from), "smb.conf no longer contains: " + from);
        return text.replace(from, to);
    }

    @AfterAll
    static void stopServer() {
        if (samba != null) {
            samba.stop();
            samba = null;
        }
    }

    /** Runs a command on the server, requires it to succeed and returns what it printed. */
    static String shell(final String command) throws Exception {
        final ExecResult result = samba.execInContainer(StandardCharsets.UTF_8, "sh", "-c", command);
        assertEquals(0, result.getExitCode(), command + ": " + result.getStderr());
        return result.getStdout();
    }

    /** Makes a directory on the plain share that every account can write to, and returns its name. */
    static String newDirectory() throws Exception {
        final String name = "legacy-" + UUID.randomUUID();
        shell("mkdir /srv/share/" + name + " && chmod 0777 /srv/share/" + name);
        return name;
    }

    /**
     * Runs the main method of a client class in a JVM of its own and requires it to succeed. Its arguments are the
     * server as host:port, the share, the user, the password and whatever the test adds.
     *
     * @param client the class to run
     * @param profile {@link #DEFAULTS}, {@link #SIGNED} or {@link #NO_EXTENDED_SECURITY}
     * @param vmOptions further options of the JVM
     * @param args further arguments of the client
     */
    static void runClient(final Class<?> client, final String profile, final List<String> vmOptions, final String... args)
            throws Exception {
        runClientAt(samba.getHost() + ":" + samba.getMappedPort(445), client, profile, vmOptions, args);
    }

    /** As {@link #runClient}, against a server named as host:port. */
    public static void runClientAt(final String address, final Class<?> client, final String profile, final List<String> vmOptions,
            final String... args) throws Exception {
        final List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        // no broadcasts for a name that the resolver of the host knows
        command.add("-Djcifs.resolveOrder=DNS");
        command.add("-Djcifs.client.responseTimeout=10000");
        command.add("-Djcifs.client.connTimeout=10000");
        command.add("-Djcifs.client.soTimeout=15000");
        switch (profile) {
        case DEFAULTS -> {
        }
        case SIGNED -> command.add("-Djcifs.client.signingPreferred=true");
        case NO_EXTENDED_SECURITY -> {
            command.add("-Djcifs.client.useExtendedSecurity=false");
            command.add("-Djcifs.lmCompatibility=0");
        }
        default -> throw new IllegalArgumentException(profile);
        }
        command.addAll(vmOptions);
        command.add(client.getName());
        command.add(address);
        command.add(server().share());
        command.add(server().user());
        command.add(server().password());
        command.addAll(List.of(args));

        final Path output = Files.createTempFile("legacy-client", ".log");
        try {
            final Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output.toFile()).start();
            if (!process.waitFor(90, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new AssertionError("the client did not finish: " + Files.readString(output, StandardCharsets.UTF_8));
            }
            assertEquals(0, process.exitValue(), Files.readString(output, StandardCharsets.UTF_8));
        } finally {
            Files.delete(output);
        }
    }
}
