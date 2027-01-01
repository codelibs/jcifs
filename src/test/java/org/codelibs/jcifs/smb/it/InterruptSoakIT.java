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
import java.io.InputStream;
import java.io.OutputStream;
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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * Many threads sharing one connection while they are interrupted over and over.
 *
 * <p>
 * The connection is never dropped, so whatever an abandoned request fails to give back - a credit, a place in the
 * queue of replies, an open file on the server - adds up until something stops working.
 * </p>
 *
 * <p>
 * Each case starts its own server, to choose how many credits it grants.
 * </p>
 */
// credits are an SMB2 matter
@RequiresDialect(DialectVersion.SMB202)
@RequiresBackend(SmbBackend.SAMBA)
class InterruptSoakIT extends AbstractSmbIT {

    private static final int THREADS = 8;

    private static final long DISTURB_SECONDS = 6;

    @ParameterizedTest(name = "max credits={0}")
    @ValueSource(ints = { 8, 512 })
    @DisplayName("interrupts fail calls but do not wear out the connection they share")
    void interruptsDoNotWearOutTheConnection(final int credits) throws Exception {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the server");
            Assumptions.abort("no Docker daemon is available to start the server");
        }
        final Properties props = new Properties();
        props.setProperty("jcifs.client.responseTimeout", "10000");
        try (GenericContainer<?> samba = server(credits)) {
            samba.start();
            final CIFSContext context = server().context(props);
            final ExecutorService executor = Executors.newFixedThreadPool(THREADS);
            try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
                final String base = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/soak/";
                try (SmbFile directory = new SmbFile(base, context)) {
                    directory.mkdir();
                }

                final AtomicBoolean disturbing = new AtomicBoolean(true);
                final AtomicInteger completed = new AtomicInteger();
                final AtomicInteger failed = new AtomicInteger();
                final Thread[] running = new Thread[THREADS];
                final List<Future<?>> workers = new ArrayList<>();
                for (int t = 0; t < THREADS; t++) {
                    final int worker = t;
                    workers.add(executor.submit(() -> {
                        running[worker] = Thread.currentThread();
                        for (int round = 0; disturbing.get(); round++) {
                            try {
                                round(base, context, worker, round);
                                completed.incrementAndGet();
                            } catch (final IOException e) {
                                failed.incrementAndGet();
                            }
                            Thread.interrupted();
                        }
                        return null;
                    }));
                }

                final Random random = new Random(1);
                final long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(DISTURB_SECONDS);
                while (System.nanoTime() < end) {
                    Thread.sleep(1 + random.nextInt(8));
                    final Thread worker = running[random.nextInt(THREADS)];
                    if (worker != null) {
                        worker.interrupt();
                    }
                }
                disturbing.set(false);
                for (final Future<?> worker : workers) {
                    worker.get(1, TimeUnit.MINUTES);
                }
                assertTrue(failed.get() > 0, "nothing was interrupted");
                assertTrue(completed.get() > 0, "no round ever got through");

                for (int round = 0; round < 3; round++) {
                    for (int t = 0; t < THREADS; t++) {
                        round(base, context, t, round);
                    }
                }
                assertEquals(1, relay.acceptedConnections(), "an interrupt cost the shared connection");
            } finally {
                executor.shutdownNow();
                context.close();
            }
        }
    }

    private static void round(final String base, final CIFSContext context, final int worker, final int round) throws IOException {
        final Random random = new Random(worker * 100_000L + round);
        final byte[] content = new byte[round % 7 == 0 ? 600_000 : 1 + random.nextInt(8_000)];
        random.nextBytes(content);
        try (SmbFile file = new SmbFile(base + "w" + worker + ".bin", context); SmbFile directory = new SmbFile(base, context)) {
            try (OutputStream out = file.getOutputStream()) {
                out.write(content);
            }
            assertEquals(content.length, file.length());
            try (InputStream in = file.getInputStream()) {
                assertArrayEquals(content, in.readAllBytes());
            }
            assertTrue(directory.list().length > 0);
        }
    }

    private static GenericContainer<?> server(final int credits) throws IOException {
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        assertTrue(base.contains("[global]"), "smb.conf no longer has a [global] section");
        final String conf = base.replace("[global]", "[global]\n   smb2 max credits = " + credits);
        return new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withCopyToContainer(Transferable.of(conf), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
    }
}
