package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.EnumSet;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlock;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2FindFirst2;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2FindFirst2Response;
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
}
