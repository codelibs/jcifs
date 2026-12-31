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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.util.Arrays;
import java.util.Properties;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import java.util.stream.Collectors;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.impl.SmbRandomAccessFile;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.codelibs.jcifs.smb.util.Encdec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A server that stops answering while the connection stays up.
 *
 * <p>
 * Nothing on the wire ends a wait for a reply that is not coming: the socket is
 * healthy and the server has simply gone quiet. Two things can end it - the
 * response timeout, {@code jcifs.client.responseTimeout}, and the waiting thread
 * being interrupted. A crawler relies on both. It sets the timeout for every
 * fetch, and it enforces its own access timeout by interrupting the worker thread,
 * after which it carries on with the same context for the next URL.
 * </p>
 *
 * <p>
 * The server sits behind a {@link TcpRelay} that holds back what it sends. Each
 * test connects before holding anything, so what is held is a reply on a live
 * session rather than the negotiation.
 * </p>
 */
class StalledReplyIT extends AbstractSmbIT {

    private static final long SHORT_RESPONSE_TIMEOUT_MILLIS = 2_000;

    /** What a crawler configures; long enough that only an interrupt can end the wait inside the bound below. */
    private static final long LONG_RESPONSE_TIMEOUT_MILLIS = 30_000;

    /**
     * How long a wait that the short timeout ended may take. A request that times out is retried
     * ({@code jcifs.client.maxRequestRetries}) and the retry waits again, so this is a multiple of the timeout rather
     * than the timeout itself; it only has to be clearly shorter than a wait that nothing ended.
     */
    private static final long TIMED_OUT_BOUND_MILLIS = 30_000;

    private static final long INTERRUPT_BOUND_MILLIS = 5_000;

    private static final int LARGE_BYTES = 1 << 20;
    private static final int STATUS_FILE_CLOSED = 0xC0000128;
    private static final byte SMB2_READ = 0x08;
    private static final byte SMB2_FLAGS_ASYNC = 0x02;
    private static final byte SMB2_FLAGS_SIGNED = 0x08;

    @Test
    @DisplayName("the response timeout ends a wait for a reply that never comes")
    void responseTimeoutEndsTheWait() throws Exception {
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final CIFSContext context = contextWithResponseTimeout(SHORT_RESPONSE_TIMEOUT_MILLIS);
            final String url = relayedUrl(relay, "target.txt");
            assertTrue(new SmbFile(url, context).exists(), "the fixture file should be reachable through the relay");

            relay.holdReplies();
            final long started = System.nanoTime();
            assertThrows(SmbException.class, () -> new SmbFile(url, context).exists(), "a request the server never answers should fail");
            final long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertTrue(elapsed >= SHORT_RESPONSE_TIMEOUT_MILLIS / 2, "the request gave up after " + elapsed + " ms, before the timeout");
            assertTrue(elapsed < TIMED_OUT_BOUND_MILLIS,
                    "the request waited " + elapsed + " ms despite a " + SHORT_RESPONSE_TIMEOUT_MILLIS + " ms response timeout");

            relay.releaseReplies();
            assertTrue(new SmbFile(url, context).exists(), "the context should serve requests again once the server answers");
        }
    }

    @Test
    @DisplayName("interrupting a thread waiting for a reply ends the wait and leaves the context usable")
    void interruptEndsTheWait() throws Exception {
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final CIFSContext context = contextWithResponseTimeout(LONG_RESPONSE_TIMEOUT_MILLIS);
            final String url = relayedUrl(relay, "target.txt");
            assertTrue(new SmbFile(url, context).exists(), "the fixture file should be reachable through the relay");

            relay.holdReplies();
            final AtomicReference<Throwable> failure = new AtomicReference<>();
            final AtomicBoolean returned = new AtomicBoolean();
            final Thread worker = new Thread(() -> {
                try {
                    new SmbFile(url, context).exists();
                    returned.set(true);
                } catch (final Throwable t) {
                    failure.set(t);
                }
            }, "stalled-reply-worker");
            worker.setDaemon(true);
            worker.start();
            awaitWaiting(worker);

            final long interrupted = System.nanoTime();
            worker.interrupt();
            worker.join(INTERRUPT_BOUND_MILLIS);
            final long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - interrupted);
            assertFalse(worker.isAlive(), () -> "the thread was still waiting " + elapsed + " ms after it was interrupted, at:\n"
                    + Arrays.stream(worker.getStackTrace()).map(frame -> "\tat " + frame).collect(Collectors.joining("\n")));
            assertFalse(returned.get(), "a request whose reply was held back should not have succeeded");
            assertNotNull(failure.get(), "the interrupted request should have failed");
            assertTrue(failure.get() instanceof SmbException, "unexpected failure: " + failure.get());

            relay.releaseReplies();
            assertTrue(new SmbFile(url, context).exists(), "the context should serve requests again after an interrupted one");
        }
    }

    /** The late reply to a large read is over 64 KiB, which the connection has to get past without losing its place. */
    @Test
    @DisplayName("an interrupted large read leaves the connection in step for the others using it")
    void interruptedReadKeepsTheConnection() throws Exception {
        abandonReadAndCarryOn(server().share(), new Properties(), new CountDownLatch(0), (fromServer, message) -> {});
    }

    @Test
    @RequiresDialect(DialectVersion.SMB300)
    @DisplayName("an interrupted large read leaves an encrypted connection in step")
    void interruptedReadKeepsTheEncryptedConnection() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.encryptionEnabled", "true");
        abandonReadAndCarryOn(server().encryptedShare(), props, new CountDownLatch(0), (fromServer, message) -> {});
    }

    /**
     * A server may report some errors without signing them. A request somebody waits for accepts that, so the same
     * reply arriving after its request was abandoned must not cost everybody else their connection.
     *
     * <p>
     * What is altered is the first reply to the abandoned READ, found by its message id: a server may announce a read
     * with STATUS_PENDING before it answers, and other reads may be answered first.
     * </p>
     */
    // alters SMB2 messages
    @RequiresDialect(DialectVersion.SMB202)
    @Test
    @DisplayName("a late unsigned error reply does not drop the connection")
    void lateUnsignedErrorReplyKeepsTheConnection() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.signingEnforced", "true");
        final AtomicLong abandonedRead = new AtomicLong(-1);
        final CountDownLatch altered = new CountDownLatch(1);
        abandonReadAndCarryOn(server().share(), props, altered, (fromServer, message) -> {
            if (message[0] != (byte) 0xFE || message[12] != SMB2_READ) {
                return;
            }
            final long mid = Encdec.dec_uint64le(message, 24);
            if (!fromServer) {
                abandonedRead.compareAndSet(-1, mid);
            } else if (mid == abandonedRead.get() && altered.getCount() > 0) {
                Encdec.enc_uint32le(STATUS_FILE_CLOSED, message, 8);
                message[16] &= ~(SMB2_FLAGS_SIGNED | SMB2_FLAGS_ASYNC);
                Arrays.fill(message, 48, 64, (byte) 0);
                altered.countDown();
            }
        });
    }

    /**
     * A caller has its array back once read() has thrown, and may use it for something else straight away, while the
     * rest of the reply is still on its way.
     */
    @Test
    @DisplayName("an interrupted read writes nothing into the caller's array once it has thrown")
    void interruptedReadLeavesTheArrayAlone() throws Exception {
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final CIFSContext context = contextWithResponseTimeout(LONG_RESPONSE_TIMEOUT_MILLIS);
            final String url = relayedUrl(relay, "abandoned-read.bin");
            try (SmbRandomAccessFile file = new SmbRandomAccessFile(new SmbFile(url, context), "rw")) {
                file.write(abandonedReadContent());
                assertAbandonedReadLeavesTheArrayAlone(relay, file, () -> new SmbFile(url, context).length());
            } finally {
                deleteQuietly(new SmbFile(url, context));
            }
        }
    }

    /**
     * Interrupts a read whose reply is held back, then uses another file on the same connection once the reply has
     * been let through.
     */
    private void abandonReadAndCarryOn(final String shareName, final Properties props, final CountDownLatch answered,
            final BiConsumer<Boolean, byte[]> alteration) throws Exception {
        final byte[] content = new byte[LARGE_BYTES];
        new Random(42).nextBytes(content);
        final CIFSContext direct = server().context(props);
        final SmbFile dir = createWorkDir(direct, shareName);
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final SmbFile written = new SmbFile(dir, "large.bin");
            try (OutputStream out = written.getOutputStream()) {
                out.write(content);
            }
            final AtomicBoolean holding = new AtomicBoolean();
            relay.inspectMessages((fromServer, message) -> {
                if (holding.get()) {
                    alteration.accept(fromServer, message);
                }
            });
            props.setProperty("jcifs.client.responseTimeout", String.valueOf(LONG_RESPONSE_TIMEOUT_MILLIS));
            final CIFSContext context = server().context(props);
            final String url = "smb://" + relay.host() + ":" + relay.port() + written.getURL().getPath();
            try (SmbRandomAccessFile abandoned = new SmbRandomAccessFile(new SmbFile(url, context), "r");
                    SmbRandomAccessFile other = new SmbRandomAccessFile(new SmbFile(url, context), "r")) {
                other.readFully(new byte[16]);
                final int connections = relay.acceptedConnections();

                holding.set(true);
                relay.holdReplies();
                interruptWhileWaiting(() -> {
                    abandoned.readFully(new byte[LARGE_BYTES]);
                    return null;
                });
                assertTrue(answered.await(10, TimeUnit.SECONDS), "the reply to be altered never came, so nothing would be tested");
                relay.releaseReplies();

                final byte[] read = new byte[LARGE_BYTES];
                other.seek(0);
                other.readFully(read);
                assertArrayEquals(content, read);
                assertEquals(connections, relay.acceptedConnections(), "the client had to reconnect");
            }
        } finally {
            deleteQuietly(dir);
        }
    }

    private CIFSContext contextWithResponseTimeout(final long millis) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.responseTimeout", String.valueOf(millis));
        return server().context(props);
    }

    private static String relayedUrl(final TcpRelay relay, final String path) {
        return "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/" + path;
    }
}
