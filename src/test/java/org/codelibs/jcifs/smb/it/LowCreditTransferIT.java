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

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.impl.SmbRandomAccessFile;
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
 * Ordinary work against a server that allows only a few credits, so that reads and writes have to be shortened to what
 * the connection holds and compound requests have to share it.
 *
 * <p>
 * The shared server allows thousands, so each case starts its own from the same image.
 * </p>
 */
// credits are an SMB2 matter
@RequiresDialect(DialectVersion.SMB202)
@RequiresBackend(SmbBackend.SAMBA)
class LowCreditTransferIT extends AbstractSmbIT {

    private static final int BYTES = 3 * 1024 * 1024 + 17;

    private static final int FILES = 120;

    private static final int THREADS = 4;

    @ParameterizedTest(name = "max credits={0}")
    @ValueSource(ints = { 3, 16, 64 })
    @DisplayName("transfers, listings and metadata are complete when the server grants few credits")
    void everythingWorksWithFewCredits(final int credits) throws Exception {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the low credit server");
            Assumptions.abort("no Docker daemon is available to start the low credit server");
        }
        final Properties props = new Properties();
        props.setProperty("jcifs.client.responseTimeout", "10000");
        try (GenericContainer<?> samba = server(credits)) {
            samba.start();
            final CIFSContext context = server().context(props);
            // through a relay, which shows a connection that was lost and silently replaced
            try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445));
                    SmbFile directory =
                            new SmbFile("smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/credits/", context)) {
                directory.mkdir();
                streamsRoundTrip(directory);
                randomAccessRoundTrips(directory);
                copiesAndListings(directory);
                threadsShareTheCredits(directory);
                directory.delete();
                assertFalse(directory.exists());
                assertEquals(1, relay.acceptedConnections(), "the connection was lost along the way");
            } finally {
                context.close();
            }
        }
    }

    private void streamsRoundTrip(final SmbFile directory) throws IOException {
        final byte[] content = content(1);
        try (SmbFile file = new SmbFile(directory, "stream.bin")) {
            try (OutputStream out = file.getOutputStream()) {
                out.write(content);
            }
            assertEquals(content.length, file.length());
            try (InputStream in = file.getInputStream()) {
                assertArrayEquals(content, in.readAllBytes());
            }
        }
    }

    private void randomAccessRoundTrips(final SmbFile directory) throws IOException {
        final byte[] content = content(2);
        try (SmbFile file = new SmbFile(directory, "random.bin"); SmbRandomAccessFile access = new SmbRandomAccessFile(file, "rw")) {
            access.write(content);
            final byte[] read = new byte[content.length - 100];
            access.seek(100);
            access.readFully(read);
            final byte[] expected = new byte[read.length];
            System.arraycopy(content, 100, expected, 0, expected.length);
            assertArrayEquals(expected, read);
        }
    }

    private void copiesAndListings(final SmbFile directory) throws IOException {
        try (SmbFile source = new SmbFile(directory, "stream.bin"); SmbFile target = new SmbFile(directory, "copy.bin")) {
            source.copyTo(target);
            try (InputStream in = target.getInputStream()) {
                assertArrayEquals(content(1), in.readAllBytes());
            }
            assertTrue(target.getSecurity().length > 0, "no ACL was returned");
        }
        try (SmbFile many = new SmbFile(directory, "many/")) {
            many.mkdir();
            // long names, so that the listing takes more than one reply
            final String padding = "n".repeat(150);
            for (int i = 0; i < FILES; i++) {
                try (SmbFile file = new SmbFile(many, padding + i)) {
                    file.createNewFile();
                }
            }
            assertEquals(FILES, many.list().length);
            many.delete();
        }
    }

    private void threadsShareTheCredits(final SmbFile directory) throws Exception {
        final ExecutorService executor = Executors.newFixedThreadPool(THREADS);
        try {
            final List<Future<?>> workers = new ArrayList<>();
            for (int t = 0; t < THREADS; t++) {
                final int worker = t;
                workers.add(executor.submit(() -> {
                    final byte[] content = content(10 + worker);
                    try (SmbFile file = new SmbFile(directory, "thread-" + worker + ".bin")) {
                        for (int round = 0; round < 3; round++) {
                            try (OutputStream out = file.getOutputStream()) {
                                out.write(content);
                            }
                            assertEquals(content.length, file.length());
                            try (InputStream in = file.getInputStream()) {
                                assertArrayEquals(content, in.readAllBytes());
                            }
                        }
                    }
                    return null;
                }));
            }
            for (final Future<?> worker : workers) {
                worker.get(2, TimeUnit.MINUTES);
            }
        } finally {
            executor.shutdownNow();
        }
    }

    private static byte[] content(final long seed) {
        final byte[] content = new byte[BYTES];
        new Random(seed).nextBytes(content);
        return content;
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
