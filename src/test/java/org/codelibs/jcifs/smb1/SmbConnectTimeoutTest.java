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
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.util.transport.ConnectionTimeoutException;
import org.codelibs.jcifs.smb.util.transport.Transport;
import org.codelibs.jcifs.smb1.util.transport.Request;
import org.codelibs.jcifs.smb1.util.transport.TransportException;
import org.junit.jupiter.api.Test;

/** A local peer accepts the negotiation request but never replies. */
class SmbConnectTimeoutTest {

    @Test
    void timeoutClosesNegotiatingSocket() throws Exception {
        final BaseContext context = new BaseContext(new PropertyConfiguration(new Properties()));
        final InetAddress local = InetAddress.getLoopbackAddress();
        final org.codelibs.jcifs.smb.Address address = new org.codelibs.jcifs.smb.netbios.UniAddress(local);
        try (ServerSocket server = new ServerSocket(0, 1, local);
                Transport transport =
                        (Transport) context.getTransportPool().getSmbTransport(context, address, server.getLocalPort(), true)) {
            assertThrows(ConnectionTimeoutException.class, () -> transport.connect(500));
            assertPeerClosed(server);
        } finally {
            context.close();
        }
    }

    @Test
    void legacyTimeoutClosesNegotiatingSocket() throws Exception {
        final InetAddress local = InetAddress.getLoopbackAddress();
        try (ServerSocket server = new ServerSocket(0, 1, local)) {
            final SmbTransport transport = new SmbTransport(new UniAddress(local), server.getLocalPort(), null, 0);
            assertThrows(TransportException.class, () -> transport.connect(500));
            assertPeerClosed(server);
        }
    }

    @Test
    void oldReceiverCannotDisconnectReplacement() throws Exception {
        final CountDownLatch reading = new CountDownLatch(1);
        final CountDownLatch failRead = new CountDownLatch(1);
        final CountDownLatch finished = new CountDownLatch(1);
        final AtomicReference<Thread> first = new AtomicReference<>();
        final AtomicInteger disconnects = new AtomicInteger();
        final SmbTransport transport = new SmbTransport(new UniAddress(InetAddress.getLoopbackAddress()), 445, null, 0) {
            @Override
            protected void doConnect() {
                first.compareAndSet(null, Thread.currentThread());
            }

            @Override
            protected Request peekKey() throws IOException {
                reading.countDown();
                try {
                    (Thread.currentThread() == first.get() ? failRead : finished).await();
                } catch (final InterruptedException e) {
                    throw new IOException(e);
                }
                throw new IOException("socket closed");
            }

            @Override
            protected void doDisconnect(final boolean hard) {
                disconnects.incrementAndGet();
            }
        };

        try {
            transport.connect(3000);
            assertTrue(reading.await(3, TimeUnit.SECONDS));
            synchronized (transport) {
                transport.disconnect(true);
                failRead.countDown();
                transport.connect(3000);
            }
            first.get().join(3000);
            assertFalse(first.get().isAlive());
            assertEquals(1, disconnects.get(), "only the first connection should have closed");
        } finally {
            transport.disconnect(true);
            failRead.countDown();
            finished.countDown();
        }
    }

    private static void assertPeerClosed(final ServerSocket server) throws IOException {
        server.setSoTimeout(2000);
        try (Socket peer = server.accept()) {
            peer.setSoTimeout(2000);
            assertTrue(peer.getInputStream().readAllBytes().length > 0, "expected a negotiation request followed by EOF");
        }
    }
}
