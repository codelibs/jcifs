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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.NtlmPasswordAuthenticator;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.impl.SmbRandomAccessFile;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * A connection that ends in the middle of a reply, on a session that is not signed, where nothing but the length of
 * what arrived says that the reply is not whole.
 *
 * <p>
 * The suite's server signs every session, so this class starts its own from the same image, with signing disabled and
 * SMB1 allowed.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
class TruncatedReplyIT extends AbstractSmbIT {

    private static final int FILE_BYTES = 60_000;

    /** Past every header, so the client is in the middle of the file's content. */
    private static final int LEAD_BYTES = 5_000;

    private static GenericContainer<?> samba;

    @BeforeAll
    static void startServer() throws IOException {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the unsigned server");
            Assumptions.abort("no Docker daemon is available to start the unsigned server");
        }
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        final String conf = replace(replace(base, "server min protocol = SMB2_02", "server min protocol = NT1"),
                "server signing = mandatory", "server signing = disabled");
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

    @ParameterizedTest
    @ValueSource(strings = { "SMB1", "SMB210", "SMB311" })
    @DisplayName("a cut off read fails")
    void cutOffReadFails(final String dialect) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", dialect);
        props.setProperty("jcifs.client.maxVersion", dialect);
        props.setProperty("jcifs.client.responseTimeout", "10000");
        // a guest session has no key, so SMB2 does not sign it either
        props.setProperty("jcifs.client.allowGuestFallback", "true");
        props.setProperty("jcifs.client.requireSecureNegotiate", "false");
        props.setProperty("jcifs.client.signingPreferred", "false");
        props.setProperty("jcifs.client.ipcSigningEnforced", "false");
        final CIFSContext context = server().context(props).withCredentials(new NtlmPasswordAuthenticator(null, "no-such-user", "x"));

        // closing the file of a connection that has gone may fail, which must not hide that the read was never tried
        boolean tried = false;
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            try (SmbRandomAccessFile file = new SmbRandomAccessFile(new SmbFile(url(relay), context), "rw")) {
                file.write(new byte[FILE_BYTES]);
                file.seek(0);
                assertCutOffReadFails(relay, () -> file.read(new byte[FILE_BYTES]));
                tried = true;
            } catch (final IOException e) {
                if (!tried) {
                    throw e;
                }
            }
        }
    }

    private String url(final TcpRelay relay) {
        return "smb://" + relay.host() + ":" + relay.port() + "/public/cut-" + UUID.randomUUID() + ".bin";
    }

    private static void assertCutOffReadFails(final TcpRelay relay, final Callable<?> read) throws Exception {
        final ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            relay.holdRepliesAfter(LEAD_BYTES);
            final Future<?> reading = executor.submit(read);
            awaitReplyBeingRead();
            relay.dropConnections();
            relay.releaseReplies();
            assertThrows(ExecutionException.class, () -> reading.get(20, TimeUnit.SECONDS), "the read reported success");
        } finally {
            executor.shutdownNow();
        }
    }
}
