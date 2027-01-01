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
import java.util.ArrayList;
import java.util.Arrays;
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
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Many threads writing, reading, renaming, listing and deleting through one context, first undisturbed and then
 * while connections are dropped and threads are interrupted.
 *
 * <p>
 * Whatever goes wrong underneath, a call may fail but may not hang, and a call that succeeds may not return other
 * data than was written.
 * </p>
 */
class ConcurrentOperationsIT extends AbstractSmbIT {

    private static final int THREADS = 8;

    private static final int ROUNDS = 15;

    private static final int LARGE_BYTES = 1_500_000;

    /** Disturbed runs go on for longer, to give more drops and interrupts something to hit. */
    private static final int DISTURBED_ROUNDS = 60;

    private CIFSContext context;

    private SmbFile workDir;

    @AfterEach
    void removeWorkDir() throws Exception {
        deleteQuietly(this.workDir);
        if (this.context != null) {
            this.context.close();
        }
    }

    @Test
    @DisplayName("mixed operations from many threads get their own results")
    void mixedOperations() throws Exception {
        run(new Properties(), server().share(), false);
    }

    @Test
    @DisplayName("mixed operations from many threads get their own results when the client enforces signing")
    void mixedOperationsSigned() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.signingEnforced", "true");
        run(props, server().share(), false);
    }

    @Test
    @RequiresDialect(DialectVersion.SMB300)
    @DisplayName("mixed operations from many threads get their own results on an encrypted share")
    void mixedOperationsEncrypted() throws Exception {
        run(encrypting(), server().encryptedShare(), false);
    }

    @Test
    @DisplayName("dropped connections and interrupts fail calls without hanging them or mixing up their data")
    void mixedOperationsOverFailingConnections() throws Exception {
        run(new Properties(), server().share(), true);
    }

    @Test
    @RequiresDialect(DialectVersion.SMB300)
    @DisplayName("the same holds on an encrypted share")
    void mixedOperationsOverFailingConnectionsEncrypted() throws Exception {
        run(encrypting(), server().encryptedShare(), true);
    }

    private void run(final Properties props, final String share, final boolean disturbed) throws Exception {
        props.setProperty("jcifs.client.responseTimeout", "10000");
        final CIFSContext context = server().context(props);
        this.context = context;
        this.workDir = createWorkDir(context, share);
        final int rounds = disturbed ? DISTURBED_ROUNDS : ROUNDS;
        final ExecutorService executor = Executors.newFixedThreadPool(THREADS);
        final AtomicBoolean disturbing = new AtomicBoolean(disturbed);
        final AtomicInteger completed = new AtomicInteger();
        final AtomicInteger failed = new AtomicInteger();
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final String base = "smb://" + relay.host() + ":" + relay.port() + "/" + share + "/" + this.workDir.getName();
            final Thread[] running = new Thread[THREADS];
            final List<Future<?>> workers = new ArrayList<>();
            for (int t = 0; t < THREADS; t++) {
                final int worker = t;
                workers.add(executor.submit(() -> {
                    running[worker] = Thread.currentThread();
                    for (int round = 0; round < rounds; round++) {
                        try {
                            round(base, context, worker, round);
                            completed.incrementAndGet();
                        } catch (final IOException e) {
                            if (!disturbed) {
                                throw e;
                            }
                            failed.incrementAndGet();
                        }
                        // an interrupt belongs to the round it arrived in
                        Thread.interrupted();
                    }
                    return null;
                }));
            }

            final Thread disturber = new Thread(() -> disturb(relay, running, disturbing), "disturber");
            disturber.start();
            for (final Future<?> worker : workers) {
                worker.get(2, TimeUnit.MINUTES);
            }
            disturbing.set(false);
            disturber.join();

            if (disturbed) {
                assertTrue(failed.get() > 0, "nothing was disturbed");
                assertTrue(completed.get() > 0, "no round ever got through");
                // once the disturbance is over everything works again
                for (int t = 0; t < THREADS; t++) {
                    round(base, context, t, rounds);
                }
            } else {
                assertEquals(THREADS * rounds, completed.get());
                assertEquals(1, relay.acceptedConnections(), "one context should keep to one connection");
            }
        } finally {
            disturbing.set(false);
            executor.shutdownNow();
        }
    }

    private static Properties encrypting() {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.encryptionEnabled", "true");
        return props;
    }

    private static void disturb(final TcpRelay relay, final Thread[] workers, final AtomicBoolean disturbing) {
        final Random random = new Random(1);
        int turn = 0;
        try {
            while (disturbing.get()) {
                Thread.sleep(40 + random.nextInt(120));
                if (!disturbing.get()) {
                    return;
                }
                if (turn++ % 2 == 0) {
                    relay.dropConnections();
                } else {
                    final Thread worker = workers[random.nextInt(workers.length)];
                    if (worker != null) {
                        worker.interrupt();
                    }
                }
            }
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** One life of a file: written, read back, renamed, found in the listing and deleted. */
    private static void round(final String base, final CIFSContext context, final int worker, final int round) throws IOException {
        final Random random = new Random(worker * 1000L + round);
        final byte[] content = new byte[round % 5 == worker % 5 ? LARGE_BYTES : 1 + random.nextInt(20_000)];
        random.nextBytes(content);
        final String name = "w" + worker + "-r" + round;
        try (SmbFile directory = new SmbFile(base + "w" + worker + "/", context);
                SmbFile file = new SmbFile(directory, name + ".tmp");
                SmbFile renamed = new SmbFile(directory, name + ".bin")) {
            if (!directory.exists()) {
                directory.mkdir();
            }
            try (OutputStream out = file.getOutputStream()) {
                out.write(content);
            }
            assertEquals(content.length, file.length(), name);
            try (InputStream in = file.getInputStream()) {
                final byte[] read = in.readAllBytes();
                assertEquals(content.length, read.length, name);
                assertArrayEquals(content, read, name);
            }
            file.renameTo(renamed);
            final List<String> names = Arrays.asList(directory.list());
            assertTrue(names.contains(name + ".bin"), () -> name + " is missing from " + names);
            assertFalse(names.contains(name + ".tmp"), () -> "the old name of " + name + " is still in " + names);
            renamed.delete();
        }
    }
}
