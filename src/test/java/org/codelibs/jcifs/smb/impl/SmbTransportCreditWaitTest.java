package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;

import java.io.IOException;
import java.lang.reflect.Field;
import java.util.EnumSet;
import java.util.Properties;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EchoRequest;
import org.codelibs.jcifs.smb.util.transport.Request;
import org.codelibs.jcifs.smb.util.transport.TransportException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Requests that wait for a credit when their connection goes away: nothing grants one on it any more.
 */
class SmbTransportCreditWaitTest {

    /** A connected transport whose server has granted no credit. */
    private static class NoCreditTransport extends SmbTransportImpl {
        private final BlockingQueue<IOException> wire = new LinkedBlockingQueue<>();
        private final Semaphore credits;

        NoCreditTransport(final CIFSContext context) throws Exception {
            super(context, mock(Address.class), 445, null, 0, false);
            final Field smb2 = SmbTransportImpl.class.getDeclaredField("smb2");
            smb2.setAccessible(true);
            smb2.setBoolean(this, true);
            final Field field = SmbTransportImpl.class.getDeclaredField("credits");
            field.setAccessible(true);
            this.credits = (Semaphore) field.get(this);
        }

        @Override
        protected void doConnect() {
        }

        @Override
        public boolean isDisconnected() {
            return false; // there is no socket to ask about
        }

        @Override
        protected Long peekKey() throws IOException {
            try {
                throw this.wire.take();
            } catch (final InterruptedException e) {
                throw new IOException(e);
            }
        }

        @Override
        protected void doSend0(final Request request) throws IOException {
            throw new TransportException("there is no connection to send on");
        }

        /** Sends a request on another thread and returns once that waits for its credit. */
        CompletableFuture<Void> sendAndAwaitTheCreditWait(final boolean holdingTheTransport) throws Exception {
            connect(5000);
            this.credits.drainPermits();
            final CompletableFuture<Void> result = new CompletableFuture<>();
            new Thread(() -> {
                try {
                    if (holdingTheTransport) {
                        synchronized (this) {
                            sendEcho();
                        }
                    } else {
                        sendEcho();
                    }
                    result.complete(null);
                } catch (final Throwable t) {
                    result.completeExceptionally(t);
                }
            }).start();
            while (!this.credits.hasQueuedThreads()) {
                Thread.onSpinWait();
            }
            return result;
        }

        private void sendEcho() throws IOException {
            sendrecv(new Smb2EchoRequest(getContext().getConfig()), null, EnumSet.noneOf(RequestParam.class));
        }
    }

    private static NoCreditTransport transport() throws Exception {
        return new NoCreditTransport(new BaseContext(new PropertyConfiguration(new Properties())));
    }

    private static Throwable failureOf(final CompletableFuture<Void> result) {
        return org.junit.jupiter.api.Assertions.assertThrows(ExecutionException.class, () -> result.get(5, TimeUnit.SECONDS)).getCause();
    }

    @Test
    @Timeout(20)
    @DisplayName("a request waiting for a credit fails when the connection is lost, though it holds the transport")
    void waiterHoldingTheTransportIsWokenByALostConnection() throws Exception {
        final NoCreditTransport transport = transport();
        final CompletableFuture<Void> result = transport.sendAndAwaitTheCreditWait(true);

        transport.wire.add(new IOException("connection reset"));

        final Throwable failure = failureOf(result);
        assertEquals(TransportException.class, failure.getClass(), String.valueOf(failure));
    }

    @Test
    @Timeout(20)
    @DisplayName("a request waiting for a credit fails when the transport is disconnected")
    void waiterIsWokenByADisconnect() throws Exception {
        final NoCreditTransport transport = transport();
        final CompletableFuture<Void> result = transport.sendAndAwaitTheCreditWait(false);

        transport.disconnect(true);

        final Throwable failure = failureOf(result);
        assertEquals(TransportException.class, failure.getClass(), String.valueOf(failure));
    }
}
