package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.io.IOException;
import org.codelibs.jcifs.smb.internal.smb1.trans.SmbComTransactionResponse;
import java.lang.reflect.Field;
import static org.junit.jupiter.api.Assertions.assertSame;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.EnumSet;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlock;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2FindFirst2;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2FindFirst2Response;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EchoRequest;
import org.codelibs.jcifs.smb.util.transport.Request;
import org.codelibs.jcifs.smb.util.transport.Response;
import org.codelibs.jcifs.smb.util.transport.TransportException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

class SmbTransportTransactionLossTest {

    /** A transport that gets the first part of a reply and then loses the connection. */
    private static class PartialReplyTransport extends SmbTransportImpl {
        private final BlockingQueue<Object> wire = new LinkedBlockingQueue<>();

        PartialReplyTransport(final CIFSContext context) {
            super(context, mock(Address.class), 445, null, 0, false);
        }

        @Override
        protected void doConnect() {
        }

        @Override
        protected synchronized boolean doDisconnect(final boolean hard, final boolean inUse) {
            return true;
        }

        @Override
        public boolean isDisconnected() {
            return false; // there is no socket to ask about
        }

        @Override
        protected Long peekKey() throws IOException {
            try {
                final Object next = this.wire.take();
                if (next instanceof IOException failure) {
                    throw failure;
                }
                return (Long) next;
            } catch (final InterruptedException e) {
                throw new IOException(e);
            }
        }

        @Override
        protected void doRecv(final Response response) {
            // nothing is decoded, so the transaction still expects the rest of its parts
        }

        @Override
        protected void doSend0(final Request request) {
            this.wire.add(this.response_map.keySet().iterator().next());
            this.wire.add(new IOException("connection reset"));
            // the receiver empties the map once it has failed
            while (!this.response_map.isEmpty()) {
                Thread.onSpinWait();
            }
        }
    }

    @Test
    @Timeout(10)
    @DisplayName("a transaction that has only part of its reply is failed when the connection is lost")
    void partialReplyIsFailed() throws Exception {
        final CIFSContext context = new BaseContext(new PropertyConfiguration(new Properties()));
        final SmbTransportImpl transport = new PartialReplyTransport(context);
        transport.connect(5000);
        final Method send = SmbTransportImpl.class.getDeclaredMethod("sendComTransaction", CommonServerMessageBlockRequest.class,
                CommonServerMessageBlock.class, Set.class);
        send.setAccessible(true);
        final Trans2FindFirst2 request = new Trans2FindFirst2(context.getConfig(), "\\", "*", 0, 100, 4096);
        request.setMaxBufferSize(65535); // as negotiated, so that it is sent in one part
        final Trans2FindFirst2Response response = new Trans2FindFirst2Response(context.getConfig());

        final Throwable error = assertThrows(InvocationTargetException.class,
                () -> send.invoke(transport, request, response, EnumSet.of(RequestParam.NO_TIMEOUT))).getCause();

        assertEquals(TransportException.class, error.getClass(), String.valueOf(error));
        assertEquals("connection reset", error.getCause().getMessage(), error.toString());
    }

    /** A transport that gets a whole reply and loses the connection before the waiting caller runs again. */
    private static class LostAfterReplyTransport extends SmbTransportImpl {
        private final BlockingQueue<Long> wire = new LinkedBlockingQueue<>();
        private volatile Thread caller;
        private volatile boolean lost;

        LostAfterReplyTransport(final CIFSContext context) {
            super(context, mock(Address.class), 445, null, 0, false);
        }

        @Override
        protected void doConnect() {
        }

        @Override
        protected synchronized boolean doDisconnect(final boolean hard, final boolean inUse) {
            return true;
        }

        @Override
        public boolean isDisconnected() {
            return this.lost;
        }

        @Override
        protected Long peekKey() throws IOException {
            try {
                final Long key = this.wire.take();
                while (this.caller.getState() != Thread.State.WAITING) {
                    Thread.onSpinWait();
                }
                return key;
            } catch (final InterruptedException e) {
                throw new IOException(e);
            }
        }

        @Override
        protected void doRecv(final Response response) throws IOException {
            try {
                final Field more = SmbComTransactionResponse.class.getDeclaredField("hasMore");
                more.setAccessible(true);
                more.setBoolean(response, false); // all of its parts are in
            } catch (final ReflectiveOperationException e) {
                throw new IOException(e);
            }
        }

        @Override
        protected void responseReceived(final Response response) {
            // the caller cannot leave its wait while this is held, so it wakes to both
            synchronized (response) {
                super.responseReceived(response);
                this.lost = true;
            }
        }

        @Override
        protected void doSend0(final Request request) {
            this.caller = Thread.currentThread();
            this.wire.add(this.response_map.keySet().iterator().next());
        }
    }

    @Test
    @Timeout(10)
    @DisplayName("a transaction reply stands when the connection is lost before the waiting caller runs")
    void completeReplyStands() throws Exception {
        final CIFSContext context = new BaseContext(new PropertyConfiguration(new Properties()));
        final SmbTransportImpl transport = new LostAfterReplyTransport(context);
        transport.connect(5000);
        final Method send = SmbTransportImpl.class.getDeclaredMethod("sendComTransaction", CommonServerMessageBlockRequest.class,
                CommonServerMessageBlock.class, Set.class);
        send.setAccessible(true);
        final Trans2FindFirst2 request = new Trans2FindFirst2(context.getConfig(), "\\", "*", 0, 100, 4096);
        request.setMaxBufferSize(65535);
        final Trans2FindFirst2Response response = new Trans2FindFirst2Response(context.getConfig());

        assertSame(response, send.invoke(transport, request, response, EnumSet.of(RequestParam.NO_TIMEOUT)));
    }

    /** A transport that loses its connection when told to. */
    private static class LostWhenToldTransport extends SmbTransportImpl {
        private final BlockingQueue<Boolean> loss = new LinkedBlockingQueue<>();
        private volatile Thread receiver;

        LostWhenToldTransport(final CIFSContext context) {
            super(context, mock(Address.class), 445, null, 0, false);
        }

        @Override
        protected void doConnect() {
        }

        @Override
        protected synchronized boolean doDisconnect(final boolean hard, final boolean inUse) {
            return true;
        }

        @Override
        public boolean isDisconnected() {
            return false; // the socket is still open when the receiver has only just failed
        }

        @Override
        protected Long peekKey() throws IOException {
            this.receiver = Thread.currentThread();
            try {
                this.loss.take();
            } catch (final InterruptedException e) {
                throw new IOException(e);
            }
            throw new IOException("connection reset");
        }

        @Override
        protected void doSend0(final Request request) {
        }

        @Override
        protected void doSend(final Request request) {
        }

        void awaitReceiver(final Thread.State state) {
            while (this.receiver == null || state != null && this.receiver.getState() != state) {
                Thread.onSpinWait();
            }
        }
    }

    private static CIFSContext withResponseTimeout() throws Exception {
        final Properties properties = new Properties();
        properties.setProperty("jcifs.client.responseTimeout", "5000");
        return new BaseContext(new PropertyConfiguration(properties));
    }

    @Test
    @Timeout(20)
    @DisplayName("a request on a lost connection does not wait for the credit the lost one took")
    void noCreditIsWaitedForOnALostConnection() throws Exception {
        final CIFSContext context = withResponseTimeout();
        final LostWhenToldTransport transport = new LostWhenToldTransport(context);
        transport.connect(5000);
        transport.awaitReceiver(null);
        final Field credits = SmbTransportImpl.class.getDeclaredField("credits");
        credits.setAccessible(true);
        ((Semaphore) credits.get(transport)).drainPermits();

        // queued behind a session setup, so ahead of the receiver for the transport
        synchronized (transport) {
            transport.loss.add(Boolean.TRUE);
            transport.awaitReceiver(Thread.State.BLOCKED);
            assertThrows(TransportException.class,
                    () -> transport.sendrecv(new Smb2EchoRequest(context.getConfig()), null, EnumSet.noneOf(RequestParam.class)));
        }
    }

    @Test
    @Timeout(20)
    @DisplayName("a transaction sent after the loss by a caller holding the transport does not wait for a reply")
    void transactionAfterTheLossFailsAtOnce() throws Exception {
        final CIFSContext context = withResponseTimeout();
        final LostWhenToldTransport transport = new LostWhenToldTransport(context);
        transport.connect(5000);
        final Method send = SmbTransportImpl.class.getDeclaredMethod("sendComTransaction", CommonServerMessageBlockRequest.class,
                CommonServerMessageBlock.class, Set.class);
        send.setAccessible(true);
        final Trans2FindFirst2 request = new Trans2FindFirst2(context.getConfig(), "\\", "*", 0, 100, 4096);
        request.setMaxBufferSize(65535);
        final Trans2FindFirst2Response response = new Trans2FindFirst2Response(context.getConfig());

        // as a DFS root referral is asked for
        synchronized (transport) {
            transport.loss.add(Boolean.TRUE);
            transport.awaitReceiver(Thread.State.BLOCKED);
            final Throwable error = assertThrows(InvocationTargetException.class,
                    () -> send.invoke(transport, request, response, EnumSet.noneOf(RequestParam.class))).getCause();

            assertTrue(error.getMessage().contains("error reading response"), error.toString());
        }
    }
}
