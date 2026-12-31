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

import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.codelibs.jcifs.smb.impl.SmbRandomAccessFile;
import java.util.Random;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.SmbServerExtension;
import org.codelibs.jcifs.smb.it.env.SmbServerFixture;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Base class for the SMB integration tests.
 *
 * <p>
 * Extending this class is what connects a test to the resolved backend and to
 * the preflight checks; it deliberately carries no assertions of its own.
 * </p>
 */
@ExtendWith(SmbServerExtension.class)
public abstract class AbstractSmbIT {

    private static final Logger log = LoggerFactory.getLogger(AbstractSmbIT.class);

    /**
     * @return the resolved server
     */
    protected static SmbServerFixture server() {
        return SmbServerResolver.resolve();
    }

    /**
     * Builds a context pinned to exactly one dialect.
     *
     * <p>
     * Both ends of the negotiation range are set, so the connection either
     * speaks this dialect or fails. That is what makes a dialect matrix test
     * meaningful: without the floor the client would silently negotiate
     * something higher and every row of the matrix would test the same thing.
     * </p>
     *
     * @param dialect the dialect to negotiate
     * @return a context that can only speak that dialect
     * @throws Exception if the context cannot be built
     */
    protected CIFSContext contextFor(final DialectVersion dialect) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", dialect.name());
        props.setProperty("jcifs.client.maxVersion", dialect.name());
        return server().context(props);
    }

    /**
     * Creates an empty directory unique to the calling test.
     *
     * @param context   the context to create it with
     * @param shareName the share to create it in
     * @return the created directory, which the caller is responsible for removing
     * @throws Exception if the directory cannot be created
     */
    protected SmbFile createWorkDir(final CIFSContext context, final String shareName) throws Exception {
        final SmbFile dir = new SmbFile(server().url(shareName, "it-" + UUID.randomUUID() + "/"), context);
        dir.mkdirs();
        return dir;
    }

    /**
     * Writes a small text file.
     *
     * @param parent   the directory to write into
     * @param name     the file name
     * @param contents the contents to write
     * @return the written file
     * @throws Exception if the file cannot be written
     */
    protected SmbFile writeFile(final SmbFile parent, final String name, final String contents) throws Exception {
        final SmbFile file = new SmbFile(parent, name);
        try (OutputStream out = file.getOutputStream()) {
            out.write(contents.getBytes(StandardCharsets.UTF_8));
        }
        return file;
    }

    /**
     * Waits until the thread is parked, which is where a request waiting for its reply sits. Interrupting it any
     * earlier would test whatever it was doing first.
     *
     * @param thread the thread making the request
     * @throws InterruptedException if interrupted while waiting
     */
    protected static void awaitWaiting(final Thread thread) throws InterruptedException {
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (System.nanoTime() < deadline) {
            final Thread.State state = thread.getState();
            if (state == Thread.State.WAITING || state == Thread.State.TIMED_WAITING) {
                return;
            }
            Thread.sleep(10);
        }
        throw new AssertionError("the request never started waiting; its thread is " + thread.getState());
    }

    /**
     * Starts an operation on a thread of its own, interrupts it while it waits for a reply, and requires it to fail.
     * The caller holds the replies back first, so that there is a wait to interrupt.
     *
     * @param operation the request to abandon
     * @throws InterruptedException if interrupted while waiting
     */
    protected static void interruptWhileWaiting(final Callable<?> operation) throws InterruptedException {
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        final Thread worker = new Thread(() -> {
            try {
                operation.call();
            } catch (final Throwable t) {
                failure.set(t);
            }
        }, "interrupted-request");
        worker.setDaemon(true);
        worker.start();
        awaitWaiting(worker);
        worker.interrupt();
        worker.join(TimeUnit.SECONDS.toMillis(5));
        assertFalse(worker.isAlive(), "the thread was still waiting after it was interrupted");
        assertNotNull(failure.get(), "the interrupted request should have failed");
    }

    /** The size of the read {@link #assertAbandonedReadLeavesTheArrayAlone} makes; its file is at least this long. */
    protected static final int ABANDONED_READ_BYTES = 60_000;

    /**
     * @return what the file of {@link #assertAbandonedReadLeavesTheArrayAlone} should hold
     */
    protected static byte[] abandonedReadContent() {
        final byte[] content = new byte[ABANDONED_READ_BYTES];
        new Random(42).nextBytes(content);
        return content;
    }

    /**
     * Waits until the client has started on a reply, which is where a relay that
     * {@link TcpRelay#holdRepliesAfter(int) holds it part way} leaves it.
     *
     * @throws InterruptedException if interrupted while waiting
     */
    protected static void awaitReplyBeingRead() throws InterruptedException {
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (System.nanoTime() < deadline) {
            if (Thread.getAllStackTraces()
                    .values()
                    .stream()
                    .anyMatch(stack -> Arrays.stream(stack).anyMatch(frame -> frame.getMethodName().startsWith("doRecvSMB")))) {
                return;
            }
            Thread.sleep(10);
        }
        throw new AssertionError("the client never started reading the reply");
    }

    /**
     * Interrupts a read while its reply is arriving, takes the array back for something else, lets the rest of the reply
     * through and requires the array to be as the caller left it.
     *
     * @param relay the relay the file was opened through
     * @param file an open file holding {@link #abandonedReadContent()}
     * @param laterRequest a request on the same connection, answered after the abandoned read
     * @throws Exception if the test could not be run
     */
    protected static void assertAbandonedReadLeavesTheArrayAlone(final TcpRelay relay, final SmbRandomAccessFile file,
            final Callable<?> laterRequest) throws Exception {
        final byte[] buffer = new byte[ABANDONED_READ_BYTES];
        file.seek(0);
        relay.holdRepliesAfter(1000);
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        final Thread worker = new Thread(() -> {
            try {
                file.read(buffer);
            } catch (final Throwable t) {
                failure.set(t);
            }
        }, "abandoned-read");
        worker.setDaemon(true);
        worker.start();
        awaitReplyBeingRead();
        worker.interrupt();
        worker.join(TimeUnit.SECONDS.toMillis(5));
        assertFalse(worker.isAlive(), "the thread was still waiting after it was interrupted");
        assertNotNull(failure.get(), "the interrupted read should have failed");

        Arrays.fill(buffer, (byte) 'z');
        relay.releaseReplies();
        laterRequest.call();

        final byte[] expected = new byte[ABANDONED_READ_BYTES];
        Arrays.fill(expected, (byte) 'z');
        assertArrayEquals(expected, buffer, "the read wrote into the array after it had thrown");

        file.seek(0);
        file.readFully(buffer);
        assertArrayEquals(abandonedReadContent(), buffer, "a read after the abandoned one");
    }

    /**
     * Removes a directory tree, ignoring anything that has already gone.
     *
     * @param file the root of the tree to remove
     */
    protected void deleteQuietly(final SmbFile file) {
        if (file == null) {
            return;
        }
        try {
            if (file.exists()) {
                file.delete();
            }
        } catch (final Exception e) {
            log.debug("Ignoring cleanup failure for {}", file, e);
        }
    }
}
