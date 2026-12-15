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
package org.codelibs.jcifs.smb.util.transport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class TransportConnectRaceTest {

    @ParameterizedTest
    @ValueSource(booleans = { true, false })
    void retryCannotOverlapAnAbandonedNegotiation(final boolean failLate) throws Exception {
        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch finish = new CountDownLatch(1);
        final CountDownLatch closed = new CountDownLatch(1);
        final AtomicInteger attempts = new AtomicInteger();
        final Transport transport = new TransportTest.TestableTransport() {
            @Override
            protected void doConnect() throws Exception {
                if (attempts.incrementAndGet() == 1) {
                    started.countDown();
                    // A blocking operation can outlive both the caller's timeout and the interrupt.
                    while (true) {
                        try {
                            finish.await();
                            break;
                        } catch (final InterruptedException ignored) {
                            // Keep the first attempt in flight until the test releases it.
                        }
                    }
                    if (failLate) {
                        throw new IOException("late failure");
                    }
                }
            }

            @Override
            protected Long peekKey() throws IOException {
                try {
                    closed.await();
                    return null;
                } catch (final InterruptedException e) {
                    throw new IOException(e);
                }
            }
        };

        try {
            assertThrows(ConnectionTimeoutException.class, () -> transport.connect(250));
            assertTrue(started.await(2, TimeUnit.SECONDS));
            assertThrows(ConnectionTimeoutException.class, () -> transport.connect(100));
            assertEquals(1, attempts.get(), "the first worker still owns the transport");
            finish.countDown();
            assertTrue(transport.connect(3000));
            assertEquals(2, attempts.get());
            assertFalse(transport.isDisconnected());
            assertTrue(transport.connect(3000));
            assertEquals(2, attempts.get(), "the successful retry must be reused");
        } finally {
            finish.countDown();
            transport.disconnect(true);
            closed.countDown();
            transport.close();
        }
    }
}
