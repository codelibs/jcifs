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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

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
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * The legacy classes against an SMB1 server that requires signing.
 *
 * <p>
 * They can only sign with extended security, which they read once per JVM and which the other SMB1 tests turn off, so
 * the client runs in a JVM of its own.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
class Smb1SignedLegacyIT extends AbstractSmbIT {

    /** Enough that the lookup is sent in fragments and answered by more than one read of the pipe. */
    private static final int SIDS = 200;

    private static final int SMB_COM_TRANSACTION = 0x25;
    private static final int FLAGS2_SECURITY_SIGNATURES = 0x0004;

    private static GenericContainer<?> samba;

    @BeforeAll
    static void startServer() throws IOException {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the SMB1 server");
            Assumptions.abort("no Docker daemon is available to start the SMB1 server");
        }
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        assertTrue(base.contains("server signing = mandatory"), "smb.conf no longer requires signing");
        final String conf = replace(replace(base, "server min protocol = SMB2_02", "server min protocol = NT1"),
                "server max protocol = SMB3_11", "server max protocol = NT1");
        samba = new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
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
        }
    }

    @Test
    @DisplayName("signed reads, writes and a SID lookup work, including replies that overflow the pipe read")
    void signedOperationsSucceed() throws Exception {
        final AtomicInteger signedOverflows = new AtomicInteger();
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            relay.inspectMessages((fromServer, message) -> {
                if (fromServer && isOverflow(message) && (message[10] & FLAGS2_SECURITY_SIGNATURES) != 0) {
                    signedOverflows.incrementAndGet();
                }
            });

            final Result result = runClient(relay);

            assertEquals(0, result.exit, result.output);
            assertNotEquals(0, signedOverflows.get(), "no signed reply overflowed, so this proves less than it says");
        }
    }

    @Test
    @DisplayName("an altered reply that overflows the pipe read is refused")
    void alteredOverflowReplyIsRefused() throws Exception {
        final AtomicBoolean altered = new AtomicBoolean();
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            relay.inspectMessages((fromServer, message) -> {
                if (fromServer && isOverflow(message) && altered.compareAndSet(false, true)) {
                    message[message.length - 1] ^= 1;
                }
            });

            final Result result = runClient(relay);

            assertTrue(altered.get(), "no reply overflowed");
            assertNotEquals(0, result.exit, result.output);
            // Closing the pipe in the finally block of the lookup fails as well and replaces the exception the caller
            // gets, so what says why is the log of the transport.
            assertTrue(result.output.contains("signature verification failure"), result.output);
        }
    }

    private static boolean isOverflow(final byte[] message) {
        // the command, then the status STATUS_BUFFER_OVERFLOW
        return (message[4] & 0xFF) == SMB_COM_TRANSACTION && message[5] == 0x05 && message[6] == 0 && message[7] == 0
                && message[8] == (byte) 0x80;
    }

    private record Result(int exit, String output) {
    }

    private static Result runClient(final TcpRelay relay) throws Exception {
        final Path output = Files.createTempFile("smb1-signed", ".log");
        try {
            final Process process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp",
                    System.getProperty("java.class.path"), "-Djcifs.client.responseTimeout=10000", "-Djcifs.util.loglevel=2",
                    Client.class.getName(), relay.host() + ":" + relay.port(), server().share(), server().user(), server().password())
                            .redirectErrorStream(true)
                            .redirectOutput(output.toFile())
                            .start();
            if (!process.waitFor(2, TimeUnit.MINUTES)) {
                process.destroyForcibly();
                throw new AssertionError("the client did not finish: " + Files.readString(output, StandardCharsets.UTF_8));
            }
            return new Result(process.exitValue(), Files.readString(output, StandardCharsets.UTF_8));
        } finally {
            Files.delete(output);
        }
    }

    /** The legacy client, with the settings it has when nothing is configured. */
    public static final class Client {

        /**
         * @param args server, share, user and password
         * @throws Exception if anything does not work, which makes the exit status non-zero
         */
        public static void main(final String[] args) throws Exception {
            final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", args[2], args[3]);

            final byte[] content = new byte[100_000];
            new Random(42).nextBytes(content);
            final SmbFile file = new SmbFile("smb://" + args[0] + "/" + args[1] + "/signed-" + UUID.randomUUID(), auth);
            try (OutputStream out = new SmbFileOutputStream(file)) {
                out.write(content);
            }
            try (InputStream in = new SmbFileInputStream(file)) {
                if (!Arrays.equals(content, in.readAllBytes())) {
                    throw new AssertionError("the file read back differs");
                }
            }
            file.delete();

            final SID[] sids = new SID[SIDS];
            for (int i = 0; i < sids.length; i++) {
                sids[i] = new SID("S-1-22-1-" + (50_000 + i));
            }
            SID.resolveSids(args[0], auth, sids);
            for (final SID sid : sids) {
                if (sid.getType() != SID.SID_TYPE_USER) {
                    throw new AssertionError("not looked up: " + sid + " is " + sid.getTypeText());
                }
            }
            System.exit(0);
        }
    }
}
