package org.codelibs.jcifs.smb.util.transport;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import org.junit.jupiter.params.provider.Arguments;
import java.util.Set;
import java.io.UncheckedIOException;
import java.io.InputStream;
import java.time.Duration;
import java.util.Collections;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.stream.Stream;

import org.codelibs.jcifs.smb.internal.smb1.com.SmbComBlankResponse;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.RuntimeCIFSException;
import org.codelibs.jcifs.smb.impl.RequestParam;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComBlankResponse;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EchoResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Optimized test for Transport class focusing on core functionality
 * with fast execution and comprehensive coverage of key behaviors.
 */
class TransportTest {

    private TestableTransport transport;

    /**
     * Minimal Transport implementation for testing core functionality
     */
    static class TestableTransport extends Transport {
        private long nextKey = 1;
        private Long peekedKey = null;
        private IOException sendException = null;
        private IOException recvException = null;
        private boolean connectFails = false;
        private boolean disconnectResult = false;

        @Override
        protected long makeKey(Request request) throws IOException {
            return nextKey++;
        }

        @Override
        protected Long peekKey() throws IOException {
            if (recvException != null) {
                throw recvException;
            }
            return peekedKey;
        }

        @Override
        protected void doSend(Request request) throws IOException {
            if (sendException != null) {
                throw sendException;
            }
        }

        @Override
        protected void doRecv(Response response) throws IOException {
            if (recvException != null) {
                throw recvException;
            }
        }

        @Override
        protected void doSkip(Long key) throws IOException {
        }

        @Override
        protected int getResponseTimeout(Request request) {
            return 1000;
        }

        @Override
        protected void doConnect() throws Exception {
            if (connectFails) {
                throw new IOException("Connect failed");
            }
        }

        @Override
        protected boolean doDisconnect(boolean hard, boolean inUse) throws IOException {
            return disconnectResult;
        }

        // Test control methods
        public void setState(int state) {
            this.state = state;
        }

        public void setPeekedKey(Long key) {
            this.peekedKey = key;
        }

        public void setSendException(IOException e) {
            this.sendException = e;
        }

        public void setRecvException(IOException e) {
            this.recvException = e;
        }

        public void setConnectFails(boolean fails) {
            this.connectFails = fails;
        }

        public void setDisconnectResult(boolean result) {
            this.disconnectResult = result;
        }

        public int getResponseMapSize() {
            return response_map.size();
        }
    }

    @BeforeEach
    void setUp() {
        transport = new TestableTransport();
    }

    @Nested
    @DisplayName("Static utility method tests")
    class StaticMethodTests {

        @Test
        @DisplayName("readn should read specified number of bytes")
        void shouldReadSpecifiedBytes() throws IOException {
            byte[] data = "Hello World Test".getBytes();
            InputStream is = new ByteArrayInputStream(data);
            byte[] buffer = new byte[20];

            int bytesRead = Transport.readn(is, buffer, 0, 5);
            assertEquals(5, bytesRead);
            assertArrayEquals("Hello".getBytes(), java.util.Arrays.copyOfRange(buffer, 0, 5));
        }

        @Test
        @DisplayName("readn should throw IOException when buffer too short")
        void shouldThrowWhenBufferTooShort() {
            InputStream is = new ByteArrayInputStream("test".getBytes());
            assertThrows(IOException.class, () -> Transport.readn(is, new byte[5], 0, 10));
        }

        @Test
        @DisplayName("readn should return 0 when no more bytes available")
        void shouldReturnZeroWhenStreamEmpty() throws IOException {
            InputStream is = new ByteArrayInputStream("Hi".getBytes());
            byte[] buffer = new byte[10];

            Transport.readn(is, buffer, 0, 2); // Read all
            int bytesRead = Transport.readn(is, buffer, 0, 5); // Try to read more
            assertEquals(0, bytesRead);
        }
    }

    @Nested
    @DisplayName("Resource management tests")
    class ResourceManagementTests {

        @Test
        @DisplayName("acquire should increment usage count")
        void shouldIncrementUsageCount() {
            long initial = transport.getUsageCount();
            transport.acquire();
            assertEquals(initial + 1, transport.getUsageCount());
        }

        @Test
        @DisplayName("release should decrement usage count")
        void shouldDecrementUsageCount() {
            transport.acquire();
            long beforeRelease = transport.getUsageCount();
            transport.release();
            assertEquals(beforeRelease - 1, transport.getUsageCount());
        }

        @Test
        @DisplayName("release should throw exception when usage count would go negative")
        void shouldThrowOnNegativeUsage() {
            transport.release(); // Make it 0
            assertThrows(RuntimeCIFSException.class, transport::release);
        }

        @Test
        @DisplayName("close should call release")
        void shouldCallReleaseOnClose() {
            long initialUsage = transport.getUsageCount();
            transport.close();
            assertEquals(initialUsage - 1, transport.getUsageCount());
        }
    }

    @Nested
    @DisplayName("State management tests")
    class StateManagementTests {

        @Test
        @DisplayName("should correctly identify disconnected states")
        void shouldIdentifyDisconnectedStates() {
            // States: 0=not connected, 1=connecting, 2=run connected, 3=connected,
            // 4=error, 5=disconnecting, 6=disconnected/invalid
            int[] disconnectedStates = { 0, 4, 5, 6 };
            int[] connectedStates = { 1, 2, 3 };

            for (int state : disconnectedStates) {
                transport.setState(state);
                assertTrue(transport.isDisconnected(), "State " + state + " should be disconnected");
            }

            for (int state : connectedStates) {
                transport.setState(state);
                assertFalse(transport.isDisconnected(), "State " + state + " should not be disconnected");
            }
        }

        @Test
        @DisplayName("should correctly identify failed states")
        void shouldIdentifyFailedStates() {
            // Failed states: 5=disconnecting, 6=disconnected/invalid
            int[] failedStates = { 5, 6 };
            int[] nonFailedStates = { 0, 1, 2, 3, 4 };

            for (int state : failedStates) {
                transport.setState(state);
                assertTrue(transport.isFailed(), "State " + state + " should be failed");
            }

            for (int state : nonFailedStates) {
                transport.setState(state);
                assertFalse(transport.isFailed(), "State " + state + " should not be failed");
            }
        }
    }

    @Nested
    @DisplayName("Connection lifecycle tests")
    class ConnectionLifecycleTests {

        @Test
        @DisplayName("connect should return true if already connected")
        void shouldReturnTrueIfAlreadyConnected() throws TransportException {
            transport.setState(3); // Connected
            assertTrue(transport.connect(1000));
        }

        @Test
        @DisplayName("connect should throw TransportException on connection failure")
        void shouldThrowOnConnectionFailure() {
            transport.setState(0); // Not connected
            transport.setConnectFails(true);
            assertThrows(TransportException.class, () -> transport.connect(1000));
        }

        @Test
        @DisplayName("disconnect should succeed when connected")
        void shouldDisconnectWhenConnected() throws IOException {
            transport.setState(3); // Connected
            assertFalse(transport.disconnect(false));
            assertEquals(6, transport.state); // Should be disconnected
        }

        @Test
        @DisplayName("disconnect should force hard disconnect from run connected state")
        void shouldForceHardDisconnectFromRunConnected() throws IOException {
            transport.setState(2); // Run connected
            assertFalse(transport.disconnect(false));
            assertEquals(6, transport.state); // Should be disconnected
        }
    }

    @Nested
    @DisplayName("Basic functionality tests")
    class BasicFunctionalityTests {

        @Test
        @DisplayName("toString should return meaningful representation")
        void shouldReturnMeaningfulToString() {
            String result = transport.toString();
            assertTrue(result.startsWith("Transport"));
            assertFalse(result.isEmpty());
        }

        @Test
        @DisplayName("should handle response map operations")
        void shouldHandleResponseMapOperations() {
            assertEquals(0, transport.getResponseMapSize());
            // Response map is accessible through protected field for testing
            // but we avoid complex interactions here for performance
        }
    }

    /** A transport whose receiver has dealt with everything by the time the caller starts to wait. */
    static class RacedTransport extends TestableTransport {
        private final BlockingQueue<Object> wire = new LinkedBlockingQueue<>();
        private final boolean replies;

        RacedTransport(final boolean replies) {
            this.replies = replies;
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
        protected void doSend(final Request request) {
            if (this.replies) {
                this.wire.add(this.response_map.keySet().iterator().next());
            }
            this.wire.add(new IOException("connection reset"));
            // the receiver empties the map once it has failed
            while (!this.response_map.isEmpty()) {
                Thread.onSpinWait();
            }
        }
    }

    static Stream<Response> responses() {
        final Configuration config = mock(Configuration.class);
        return Stream.of(new SmbComBlankResponse(config), new Smb2EchoResponse(config));
    }

    @ParameterizedTest
    @MethodSource("responses")
    @Timeout(10)
    @DisplayName("a connection lost before the caller waits is reported as a transport failure")
    void lossBeforeTheWaitIsReported(final Response response) throws Exception {
        final TestableTransport connection = new RacedTransport(false);
        connection.connect(5000);

        final TransportException error =
                assertThrows(TransportException.class, () -> connection.sendrecv(mock(Request.class), response, Collections.emptySet()));

        assertEquals("connection reset", error.getCause().getMessage());
    }

    @ParameterizedTest
    @MethodSource("responses")
    @Timeout(10)
    @DisplayName("a reply that arrived stands when the connection is lost before the caller takes it")
    void replyStandsWhenTheConnectionIsLostAfterIt(final Response response) throws Exception {
        final TestableTransport connection = new RacedTransport(true);
        connection.connect(5000);

        assertSame(response, connection.sendrecv(mock(Request.class), response, Collections.emptySet()));
        assertNull(response.getException());
    }

    /** A transport that loses the connection after the reply, before the waiting caller runs again. */
    static class LostAfterReplyTransport extends TestableTransport {
        private final BlockingQueue<Long> wire = new LinkedBlockingQueue<>();
        private volatile Thread caller;

        @Override
        protected Long peekKey() throws IOException {
            try {
                final Long key = this.wire.take();
                while (this.caller.getState() != Thread.State.WAITING && this.caller.getState() != Thread.State.TIMED_WAITING) {
                    Thread.onSpinWait();
                }
                return key;
            } catch (final InterruptedException e) {
                throw new IOException(e);
            }
        }

        @Override
        protected void doSend(final Request request) {
            this.caller = Thread.currentThread();
            this.wire.add(this.response_map.keySet().iterator().next());
        }

        @Override
        protected void responseReceived(final Response response) {
            // the caller cannot leave its wait while this is held, so it wakes to both
            synchronized (response) {
                super.responseReceived(response);
                try {
                    disconnect(true);
                } catch (final IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
        }
    }

    static Stream<Arguments> responsesAndWaits() {
        return Stream.of(Set.of(), Set.of(RequestParam.NO_TIMEOUT))
                .flatMap(params -> responses().map(response -> Arguments.of(response, params)));
    }

    @ParameterizedTest
    @MethodSource("responsesAndWaits")
    @Timeout(10)
    @DisplayName("a reply stands when the connection is lost before the waiting caller runs")
    void replyStandsForAWaitingCaller(final Response response, final Set<RequestParam> params) throws Exception {
        final TestableTransport connection = new LostAfterReplyTransport();
        connection.connect(5000);

        assertSame(response, connection.sendrecv(mock(Request.class), response, params));
    }

    /** A transport that loses its connection when told to, or once a request has been sent and is waited for. */
    static class LostWhileHeldTransport extends TestableTransport {
        private final BlockingQueue<Boolean> loss = new LinkedBlockingQueue<>();
        private final boolean endOfStream;
        private volatile Thread caller;
        private volatile Thread receiver;

        LostWhileHeldTransport(final boolean endOfStream) {
            this.endOfStream = endOfStream;
        }

        @Override
        protected Long peekKey() throws IOException {
            this.receiver = Thread.currentThread();
            try {
                this.loss.take();
                while (this.caller != null && this.caller.getState() != Thread.State.TIMED_WAITING) {
                    Thread.onSpinWait();
                }
            } catch (final InterruptedException e) {
                throw new IOException(e);
            }
            if (this.endOfStream) {
                return null;
            }
            throw new IOException("connection reset");
        }

        @Override
        protected void doSend(final Request request) {
            if (this.loss.isEmpty() && this.caller == null && this.receiver.getState() != Thread.State.BLOCKED) {
                this.caller = Thread.currentThread();
                this.loss.add(Boolean.TRUE);
            }
        }

        @Override
        protected int getResponseTimeout(final Request request) {
            return 5000;
        }
    }

    static Stream<Arguments> responsesAndLosses() {
        return Stream.of(false, true).flatMap(endOfStream -> responses().map(response -> Arguments.of(response, endOfStream)));
    }

    @ParameterizedTest
    @MethodSource("responsesAndLosses")
    @Timeout(20)
    @DisplayName("a caller holding the transport learns at once that the connection is lost under its request")
    void lossIsReportedToACallerHoldingTheTransport(final Response response, final boolean endOfStream) throws Exception {
        final LostWhileHeldTransport connection = new LostWhileHeldTransport(endOfStream);
        connection.connect(5000);
        // the receiver starts on its own thread, and the request must not be sent before it reads
        while (connection.receiver == null) {
            Thread.onSpinWait();
        }

        // session setup and tree connect wait for their replies like this
        synchronized (connection) {
            final TransportException error = assertThrows(TransportException.class,
                    () -> connection.sendrecv(mock(Request.class), response, Collections.emptySet()));
            assertFalse(error instanceof RequestTimeoutException, "waited out the timeout");
        }
    }

    @ParameterizedTest
    @MethodSource("responsesAndLosses")
    @Timeout(20)
    @DisplayName("a request made on a transport whose connection is already lost does not wait for a reply")
    void requestAfterTheLossFailsAtOnce(final Response response, final boolean endOfStream) throws Exception {
        final LostWhileHeldTransport connection = new LostWhileHeldTransport(endOfStream);
        connection.connect(5000);

        synchronized (connection) {
            connection.loss.add(Boolean.TRUE);
            // until the receiver has noticed, and stopped to wait for the transport
            while (connection.receiver == null || connection.receiver.getState() != Thread.State.BLOCKED) {
                Thread.onSpinWait();
            }
            final TransportException error = assertThrows(TransportException.class,
                    () -> connection.sendrecv(mock(Request.class), response, Collections.emptySet()));
            assertFalse(error instanceof RequestTimeoutException, "waited out the timeout");
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void interruptLeavesSharedTransportUsable(final boolean noTimeout) throws IOException {
        final TestableTransport connection = new TestableTransport() {
            @Override
            protected void doSend(final Request request) {
                if (this.response_map.containsKey(1L)) {
                    Thread.currentThread().interrupt();
                } else {
                    this.response_map.get(2L).received();
                }
            }
        };
        connection.setState(3);
        final Request request = mock(Request.class);
        final Response response = new Smb2EchoResponse(mock(Configuration.class));
        try {
            final TransportException error = assertThrows(TransportException.class, () -> connection.sendrecv(request, response,
                    noTimeout ? Collections.singleton(RequestParam.NO_TIMEOUT) : Collections.emptySet()));
            assertTrue(error.getCause() instanceof InterruptedException);
            assertFalse(Thread.currentThread().isInterrupted());
            assertFalse(connection.isDisconnected());
            assertEquals(0, connection.getResponseMapSize());
            assertTrue(connection.sendrecv(request, response, Collections.emptySet()).isReceived());
        } finally {
            Thread.interrupted();
        }
    }

    @ParameterizedTest(name = "before the wait: {0}")
    @ValueSource(booleans = { false, true })
    @DisplayName("a reply that failed to decode fails the call without waiting out the timeout")
    void replyThatFailedToDecodeFailsAtOnce(final boolean beforeTheWait) throws Exception {
        // an SMB1 response records the failure and wakes the waiter, without being marked as in error
        final SmbComBlankResponse response = new SmbComBlankResponse(mock(Configuration.class));
        final IOException cause = new IOException("cannot decode");
        final TestableTransport connection = new TestableTransport() {
            @Override
            protected int getResponseTimeout(final Request request) {
                return 60_000;
            }

            @Override
            protected void doSend(final Request request) {
                if (beforeTheWait) {
                    response.exception(cause);
                    return;
                }
                final Thread receiver = new Thread(() -> {
                    try {
                        Thread.sleep(200);
                    } catch (final InterruptedException e) {
                        return;
                    }
                    response.exception(cause);
                });
                receiver.setDaemon(true);
                receiver.start();
            }
        };
        connection.setState(3);

        final TransportException error = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> assertThrows(TransportException.class,
                () -> connection.sendrecv(mock(Request.class), response, Collections.emptySet())));

        assertSame(cause, error.getCause());
    }
}
