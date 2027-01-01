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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.Random;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.impl.SmbRandomAccessFile;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * Interrupted transfers and lost connections against a server that allows only a few credits, where the credits granted
 * by the replies nobody waited for are needed for the next request to go out at all, and more requests than there are
 * credits wait for one.
 *
 * <p>
 * The shared server allows thousands, so this class starts its own from the same image.
 * </p>
 */
// credits are an SMB2 matter
@RequiresDialect(DialectVersion.SMB202)
@RequiresBackend(SmbBackend.SAMBA)
class LowCreditInterruptIT extends AbstractSmbIT {

    private static final int MAX_CREDITS = 4;
    private static final int LARGE_BYTES = 1 << 20;

    private static GenericContainer<?> samba;

    @BeforeAll
    static void startServer() throws IOException {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the low credit server");
            Assumptions.abort("no Docker daemon is available to start the low credit server");
        }
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        assertTrue(base.contains("[global]"), "smb.conf no longer has a [global] section");
        final String conf = base.replace("[global]", "[global]\n   smb2 max credits = " + MAX_CREDITS);
        samba = new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withCopyToContainer(Transferable.of(conf), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        samba.start();
    }

    @AfterAll
    static void stopServer() {
        if (samba != null) {
            samba.stop();
        }
    }

    @Test
    @DisplayName("requests waiting for a credit when the connection is lost are sent on the next one")
    void waitingRequestsSurviveALostConnection() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.responseTimeout", "60000");
        final CIFSContext context = server().context(props);
        // more than there are credits, so that some wait for one
        final ExecutorService threads = Executors.newFixedThreadPool(MAX_CREDITS * 3);
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
            try (SmbFile share = new SmbFile(url, context)) {
                assertTrue(share.exists());
            }
            relay.holdReplies();
            final List<Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < MAX_CREDITS * 3; i++) {
                final String missing = url + "no-such-file-" + i;
                results.add(threads.submit(() -> {
                    try (SmbFile file = new SmbFile(missing, context)) {
                        return file.exists();
                    }
                }));
            }
            // nothing tells that they all wait; with the replies held, those past the credits granted do
            Thread.sleep(2000);
            relay.dropConnections();
            relay.releaseReplies();
            for (final Future<Boolean> result : results) {
                // well within the response timeout, which is what a request left waiting would take
                assertFalse(result.get(30, TimeUnit.SECONDS));
            }
        } finally {
            threads.shutdownNow();
        }
    }

    @ParameterizedTest(name = "write={0}")
    @ValueSource(booleans = { false, true })
    @DisplayName("interrupted transfers do not use up the credits of the connection")
    void interruptedTransfersReturnTheirCredits(final boolean write) throws Exception {
        final byte[] content = new byte[LARGE_BYTES];
        new Random(42).nextBytes(content);
        final Properties props = new Properties();
        props.setProperty("jcifs.client.responseTimeout", "10000");
        final CIFSContext context = server().context(props);
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/credits-" + write + ".bin";
            try (SmbRandomAccessFile file = new SmbRandomAccessFile(new SmbFile(url, context), "rw")) {
                file.write(content);
                final int connections = relay.acceptedConnections();

                // one more time than there are credits, so that losing even one each time would show
                for (int i = 0; i <= MAX_CREDITS; i++) {
                    file.seek(0);
                    relay.holdReplies();
                    interruptWhileWaiting(() -> {
                        if (write) {
                            file.write(content);
                        } else {
                            file.readFully(new byte[LARGE_BYTES]);
                        }
                        return null;
                    });
                    relay.releaseReplies();
                    assertEquals(LARGE_BYTES, new SmbFile(url, context).length(), "after interrupt " + (i + 1));
                }

                final byte[] read = new byte[LARGE_BYTES];
                file.seek(0);
                file.readFully(read);
                assertArrayEquals(content, read);
                assertEquals(connections, relay.acceptedConnections(), "the client had to reconnect");
            }
        }
    }
}
