/*
 * © 2026 CodeLibs, Inc.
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.it.AbstractSmbIT;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * The reply that completes the first logon of a signed SMB1 connection is the first one the server signs, and it is
 * checked like any later one. The relay flips a bit in its signature, in both clients.
 */
@RequiresBackend(SmbBackend.SAMBA)
class Smb1LogonSignatureIT extends AbstractSmbIT {

    private static GenericContainer<?> samba;

    @BeforeAll
    static void startServer() throws IOException {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the SMB1 server");
            Assumptions.abort("no Docker daemon is available to start the SMB1 server");
        }
        // no dialect pin reaches either client here, so a pinned run would only repeat the tests
        Assumptions.assumeTrue(server().pinnedDialect() == null, "these tests do not follow the pinned dialect");
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        final String from = "server min protocol = SMB2_02";
        assertTrue(base.contains(from), "smb.conf no longer contains: " + from);
        samba = new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withCopyToContainer(Transferable.of(base.replace(from, "server min protocol = NT1")), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        samba.start();
    }

    @AfterAll
    static void stopServer() {
        if (samba != null) {
            samba.stop();
            samba = null;
        }
    }

    // with SPNEGO the reply is verified after it has been read, with NTLMSSP alone as it is received
    @ParameterizedTest(name = "raw NTLM: {0}, status altered: {1}")
    @CsvSource({ "false,false", "true,false", "false,true", "true,true" })
    @DisplayName("the first logon fails when its last reply is altered")
    void alteredFirstLogonReplyIsRefused(final boolean rawNtlm, final boolean status) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", "SMB1");
        props.setProperty("jcifs.client.maxVersion", "SMB1");
        props.setProperty("jcifs.useRawNTLM", Boolean.toString(rawNtlm));
        // looking for a DFS namespace logs on first, and passes over a failure of it
        props.setProperty("jcifs.client.dfs.disabled", "true");
        final CIFSContext context = server().context(props);

        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            final AtomicBoolean armed = alterFirstLogonReply(relay, status);
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";

            try (org.codelibs.jcifs.smb.impl.SmbFile share = new org.codelibs.jcifs.smb.impl.SmbFile(url, context)) {
                final SmbException e = assertThrows(SmbException.class, share::exists);
                assertTrue(isSignatureFailure(e), () -> "failed for another reason: " + e);
            }
            assertFalse(armed.get(), "the reply should have been altered");

            try (org.codelibs.jcifs.smb.impl.SmbFile share = new org.codelibs.jcifs.smb.impl.SmbFile(url, context)) {
                assertTrue(share.exists(), "the context should be usable again");
            }
        }
    }

    @ParameterizedTest(name = "status altered: {0}")
    @ValueSource(booleans = { false, true })
    @DisplayName("the first logon of the legacy client fails when its last reply is altered")
    void alteredFirstLogonReplyIsRefusedByTheLegacyClient(final boolean status) throws Exception {
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            final AtomicBoolean armed = alterFirstLogonReply(relay, status);

            runLegacyClient(relay.host() + ":" + relay.port(), server().share(), server().user(), server().password());

            assertFalse(armed.get(), "the reply should have been altered");
        }
    }

    /*
     * Alters the first reply that completes a session setup, and returns whether it still waits: a bit of its signature,
     * or its status, to the one that asks for another round (0xC0000016).
     */
    private static AtomicBoolean alterFirstLogonReply(final TcpRelay relay, final boolean status) {
        final AtomicBoolean armed = new AtomicBoolean(true);
        relay.inspectMessages((fromServer, message) -> {
            // the command, then the status, which is 0 only in the reply that completes the logon; the signature is at 14
            if (fromServer && (message[0] & 0xFF) == 0xFF && message[4] == 0x73 && message[5] == 0 && message[6] == 0 && message[7] == 0
                    && message[8] == 0 && armed.compareAndSet(true, false)) {
                if (status) {
                    message[5] = 0x16;
                    message[8] = (byte) 0xC0;
                } else {
                    message[14] ^= 1;
                }
            }
        });
        return armed;
    }

    private static boolean isSignatureFailure(final Throwable failure) {
        for (Throwable t = failure; t != null; t = t.getCause()) {
            if (String.valueOf(t.getMessage()).contains("Signature verification failed")) {
                return true;
            }
        }
        return false;
    }

    /* The legacy classes read their settings once for the whole JVM, so the legacy client gets a JVM of its own. */
    private static void runLegacyClient(final String... args) throws Exception {
        final Path output = Files.createTempFile("legacy-client", ".log");
        try {
            final Process process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp",
                    System.getProperty("java.class.path"), "-Djcifs.resolveOrder=DNS", "-Djcifs.client.responseTimeout=10000",
                    "-Djcifs.client.soTimeout=15000", "-Djcifs.client.signingPreferred=true", "-Djcifs.client.dfs.disabled=true",
                    LegacyClient.class.getName(), args[0], args[1], args[2], args[3]).redirectErrorStream(true)
                            .redirectOutput(output.toFile())
                            .start();
            if (!process.waitFor(90, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new AssertionError("the client did not finish: " + Files.readString(output, StandardCharsets.UTF_8));
            }
            assertEquals(0, process.exitValue(), Files.readString(output, StandardCharsets.UTF_8));
        } finally {
            Files.delete(output);
        }
    }

    /** The legacy client. */
    public static final class LegacyClient {

        /**
         * @param args server, share, user and password
         */
        public static void main(final String[] args) {
            try {
                final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", args[2], args[3]);
                final String url = "smb1://" + args[0] + "/" + args[1] + "/";

                final org.codelibs.jcifs.smb1.SmbException e =
                        assertThrows(org.codelibs.jcifs.smb1.SmbException.class, () -> new SmbFile(url, auth).exists());
                assertTrue(e.getMessage().contains("Signature verification failed"), e.toString());
                assertTrue(new SmbFile(url, auth).exists(), "the logon should work when made again");
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }
    }
}
