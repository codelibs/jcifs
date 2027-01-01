/*
 *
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
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */
package org.codelibs.jcifs.smb.util.transport;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Iterator;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;

import org.codelibs.jcifs.smb.RuntimeCIFSException;
import org.codelibs.jcifs.smb.impl.RequestParam;
import org.codelibs.jcifs.smb.internal.util.TransportConnector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * This class simplifies communication for protocols that support
 * multiplexing requests. It encapsulates a stream and some protocol
 * knowledge (provided by a concrete subclass) so that connecting,
 * disconnecting, sending, and receiving can be syncronized
 * properly. Apparatus is provided to send and receive requests
 * concurrently.
 */

/**
 * Abstract base class for network transport implementations in JCIFS.
 * This class handles the low-level transport protocol for SMB communication.
 */
public abstract class Transport implements Runnable, AutoCloseable {

    /**
     * Default constructor for Transport
     */
    protected Transport() {
        // Default constructor
    }

    private static int id = 0;
    private static final Logger log = LoggerFactory.getLogger(Transport.class);

    /**
     * Read bytes from the input stream into a buffer
     *
     * @param in the input stream to read from
     * @param b the buffer to read into
     * @param off the offset in the buffer to start writing
     * @param len the number of bytes to read
     * @return number of bytes read
     * @throws IOException if an I/O error occurs
     */
    public static int readn(final InputStream in, final byte[] b, final int off, final int len) throws IOException {
        int i = 0, n = -5;

        if (off + len > b.length) {
            throw new IOException("Buffer too short, bufsize " + b.length + " read " + len);
        }

        while (i < len) {
            n = in.read(b, off + i, len - i);
            if (n <= 0) {
                break;
            }
            i += n;
        }

        return i;
    }

    /*
     * state values
     * 0 - not connected
     * 1 - connecting
     * 2 - run connected
     * 3 - connected
     * 4 - error
     * 5 - disconnecting
     * 6 - disconnected/invalid
     */
    /**
     * Current state of the transport connection
     */
    protected volatile int state = 0;

    /**
     * Name identifier for this transport instance
     */
    protected String name = "Transport" + id++;
    private volatile Thread thread;
    private volatile TransportException te;
    /** The receiver that gave its connection up, and why. It stays the current one until another connection is made. */
    private volatile Thread lostReceiver;
    private volatile Exception lossCause;
    private final TransportConnector connector = new TransportConnector();

    /**
     * Lock object for synchronizing input operations
     */
    protected final Object inLock = new Object();
    /**
     * Lock object for synchronizing output operations
     */
    protected final Object outLock = new Object();

    /**
     * Map for tracking pending responses by their key
     */
    protected final Map<Long, Response> response_map = new ConcurrentHashMap<>(10);
    private final AtomicLong usageCount = new AtomicLong(1);

    /**
     * Acquires a reference to this transport, incrementing the usage count.
     *
     * @return session increased usage count
     */
    public Transport acquire() {
        final long usage = this.usageCount.incrementAndGet();
        if (log.isTraceEnabled()) {
            log.trace("Acquire transport " + usage + " " + this);
        }
        return this;
    }

    /**
     * {@inheritDoc}
     *
     * @see java.lang.AutoCloseable#close()
     */
    @Override
    public void close() {
        release();
    }

    /**
     * Releases a reference to this transport, decrementing the usage count.
     */
    public void release() {
        final long usage = this.usageCount.decrementAndGet();
        if (log.isTraceEnabled()) {
            log.trace("Release transport " + usage + " " + this);
        }

        if (usage == 0) {
            if (log.isTraceEnabled()) {
                log.trace("Transport usage dropped to zero " + this);
            }
        } else if (usage < 0) {
            throw new RuntimeCIFSException("Usage count dropped below zero");
        }
    }

    /**
     * {@inheritDoc}
     *
     * @see java.lang.Object#finalize()
     */
    @Override
    @SuppressWarnings("removal")
    protected void finalize() throws Throwable {
        if (!isDisconnected() && this.usageCount.get() != 0) {
            log.warn("Session was not properly released");
        }
    }

    /**
     * Gets the current usage count for this transport.
     *
     * @return the number of known usages
     */
    protected long getUsageCount() {
        return this.usageCount.get();
    }

    /**
     * Generate a unique key for the given request
     *
     * @param request the request to generate a key for
     * @return the generated key
     * @throws IOException if an I/O error occurs
     */
    protected abstract long makeKey(Request request) throws IOException;

    /**
     * Peek at the next key without removing it from the input stream
     *
     * @return the next key or null if none available
     * @throws IOException if an I/O error occurs
     */
    protected abstract Long peekKey() throws IOException;

    /**
     * Send a request over the transport
     *
     * @param request the request to send
     * @throws IOException if an I/O error occurs
     */
    protected abstract void doSend(Request request) throws IOException;

    /**
     * Receive a response from the transport
     *
     * @param response the response object to populate
     * @throws IOException if an I/O error occurs
     */
    protected abstract void doRecv(Response response) throws IOException;

    /**
     * Skip a response with the given key
     *
     * @param key the key of the response to skip
     * @throws IOException if an I/O error occurs
     */
    protected abstract void doSkip(Long key) throws IOException;

    /**
     * Checks if the transport is disconnected.
     *
     * @return whether the transport is disconnected
     */
    public boolean isDisconnected() {
        return this.state == 4 || this.state == 5 || this.state == 6 || this.state == 0;
    }

    /**
     * Checks if the transport is in a failed state.
     *
     * @return whether the transport is marked failed
     */
    public boolean isFailed() {
        return this.state == 5 || this.state == 6;
    }

    /**
     * Send a request message and recieve response
     *
     * @param <T> the response type
     * @param request the request to send
     * @param response the response object to populate
     * @param params additional parameters for the request
     * @return the response
     * @throws IOException if an I/O error occurs
     */
    public <T extends Response> T sendrecv(final Request request, final T response, final Set<RequestParam> params) throws IOException {
        if (isDisconnected() && this.state != 5) {
            throw new TransportException("Transport is disconnected " + this.name);
        }
        try {
            final long timeout = !params.contains(RequestParam.NO_TIMEOUT) ? getResponseTimeout(request) : 0;

            final long firstKey = doSend(request, response, params, timeout);

            if (Thread.currentThread() == this.thread) {
                // we are in the transport thread, ie. on idle disconnecting
                // this is synchronous operation
                // This does not handle compound requests
                synchronized (this.inLock) {
                    final Long peekKey = peekKey();
                    if (peekKey == firstKey) {
                        doRecv(response);
                        responseReceived(response);
                        return response;
                    }
                    doSkip(peekKey);
                }
            }

            return waitForResponses(request, response, timeout);
        } catch (final IOException ioe) {
            log.warn("sendrecv failed", ioe);
            try {
                disconnect(true);
            } catch (final IOException ioe2) {
                ioe.addSuppressed(ioe2);
                log.info("disconnect failed", ioe2);
            }
            throw ioe;
        } catch (final InterruptedException ie) {
            // Other callers may still be using the same connection.
            throw new TransportException(ie);
        } finally {
            Response curResp = response;
            Request curReq = request;
            while (curResp != null) {
                unregisterResponse(curReq, curResp);
                final Request next = curReq.getNext();
                if (next == null) {
                    break;
                }
                curReq = next;
                curResp = next.getResponse();
            }
        }
    }

    /** Stops routing replies to a caller that has finished waiting. */
    protected void unregisterResponse(final Request request, final Response response) {
        this.response_map.remove(response.getMid());
        if (!response.isReceived()) {
            // the receiver may have looked it up already, and be reading it
            response.abandon();
        }
    }

    /** Signals completion on the receiver thread, even if the caller has stopped waiting. */
    protected void responseReceived(final Response response) {
        response.received();
    }

    /**
     * Sends a request and manages the response handling.
     *
     * @param <T> the response type
     * @param request the request to send
     * @param response the response object to populate
     * @param params additional parameters for the request
     * @param timeout the maximum time to wait for the response in milliseconds
     * @return the key associated with the request
     * @throws IOException if an I/O error occurs
     */
    protected <T extends Response> long doSend(final Request request, final T response, final Set<RequestParam> params, final long timeout)
            throws IOException {
        final long firstKey = prepareRequests(request, response, params, timeout);
        doSend(request);
        return firstKey;
    }

    /**
     * @param request
     * @param response
     * @param params
     * @param timeout
     * @param firstKey
     * @return
     * @throws IOException
     */
    private <T extends Response> long prepareRequests(final Request request, final T response, final Set<RequestParam> params,
            final long timeout) throws IOException {
        Response curResp = response;
        Request curReq = request;
        long firstKey = 0;
        while (curResp != null) {
            curResp.reset();

            if (params.contains(RequestParam.RETAIN_PAYLOAD)) {
                curResp.retainPayload();
            }

            final long k = makeKey(curReq);

            if (firstKey == 0) {
                firstKey = k;
            }

            if (timeout > 0) {
                curResp.setExpiration(System.currentTimeMillis() + timeout);
            } else {
                curResp.setExpiration(null);
            }

            curResp.setMid(k);
            this.response_map.put(k, curResp);
            failIfLost(curResp);

            final Request next = curReq.getNext();
            if (next == null) {
                break;
            }
            curReq = next;
            curResp = next.getResponse();
        }
        return firstKey;
    }

    /**
     * @param request
     * @param response
     * @param timeout
     * @return first response
     * @throws InterruptedException
     * @throws TransportException
     */
    private <T extends Response> T waitForResponses(final Request request, final T response, long timeout)
            throws InterruptedException, TransportException {
        Response curResp = response;
        Request curReq = request;
        while (curResp != null) {
            synchronized (curResp) {
                // The connection, or the decoding of the reply, may have failed before the caller got here, and then
                // nothing is left to wake a wait. A failed SMB2 reply also reads as received.
                if (curResp.getException() != null) {
                    throw new TransportException(this.name + " error reading response to " + curReq, curResp.getException());
                }
                if (!curResp.isReceived()) {
                    if (timeout > 0) {
                        curResp.wait(timeout);
                        if (!curResp.isReceived() && handleIntermediate(curReq, curResp)) {
                            continue;
                        }
                        // a reply that has arrived stands, whatever has happened to the connection since
                        if (curResp.isReceived()) {
                            continue;
                        }

                        // an SMB1 response records the failure without being marked as in error
                        if (curResp.isError() || curResp.getException() != null) {
                            throw new TransportException(this.name + " error reading response to " + curReq, curResp.getException());
                        }
                        if (isDisconnected() && this.state != 5) {
                            throw new TransportException(
                                    String.format("Transport was disconnected while waiting for a response (transport: %s state: %d),",
                                            this.name, this.state));
                        }
                        timeout = curResp.getExpiration() - System.currentTimeMillis();
                        if (timeout <= 0) {
                            if (log.isDebugEnabled()) {
                                log.debug("State is " + this.state);
                            }
                            throw new RequestTimeoutException(this.name + " timedout waiting for response to " + curReq);
                        }
                        continue;
                    }

                    curResp.wait();
                    if (handleIntermediate(curReq, curResp) || curResp.isReceived()) {
                        continue;
                    }
                    if (log.isDebugEnabled()) {
                        log.debug("Wait returned state is " + this.state);
                    }
                    if (isDisconnected()) {
                        throw new TransportException("Transport was disconnected while waiting for a response");
                    }
                    continue;
                }
            }

            final Request next = curReq.getNext();
            if (next == null) {
                break;
            }
            curReq = next;
            curResp = next.getResponse();
        }
        return response;
    }

    /**
     * Handles intermediate responses during request processing.
     *
     * @param <T> the response type
     * @param request the request being processed
     * @param response the intermediate response
     * @return true if more responses are expected, false otherwise
     */
    protected <T extends Response> boolean handleIntermediate(final Request request, final T response) {
        return false;
    }

    /**
     * Gets the response timeout for a specific request.
     *
     * @param request the request to get timeout for
     * @return the timeout in milliseconds
     */
    protected abstract int getResponseTimeout(Request request);

    private void loop() {
        while (this.thread == Thread.currentThread()) {
            try {
                synchronized (this.inLock) {
                    Long key;
                    try {
                        key = peekKey();
                    } catch (final SocketTimeoutException e) {
                        log.trace("Socket timeout during peekKey", e);
                        if (getUsageCount() > 0) {
                            if (log.isDebugEnabled()) {
                                log.debug("Transport still in use, no idle timeout " + this);
                            }
                            // notify, so that callers with timed-out requests can handle them
                            for (final Response response : this.response_map.values()) {
                                synchronized (response) {
                                    response.notifyAll();
                                }
                            }
                            continue;
                        }

                        if (log.isDebugEnabled()) {
                            log.debug(String.format("Idle timeout on %s", this.name));
                        }
                        throw e;
                    }
                    if (key == null) {
                        throw new IOException("end of stream");
                    }

                    final Response response = this.response_map.get(key);
                    if (response == null) {
                        if (log.isDebugEnabled()) {
                            log.debug("Unexpected message id, skipping message " + key);
                        }
                        doSkip(key);
                    } else {
                        doRecv(response);
                        responseReceived(response);
                    }
                }
            } catch (final Exception ex) {
                final String msg = ex.getMessage();
                final boolean timeout = ex instanceof SocketTimeoutException || msg != null && msg.equals("Read timed out");
                final boolean closed = msg != null && msg.equals("Socket closed");

                if (closed) {
                    log.trace("Remote closed connection");
                } else if (timeout) {
                    log.debug("socket timeout in non peek state", ex);
                } else {
                    log.debug("recv failed", ex);
                }

                // Session setup and tree connect wait for their replies while holding this transport, so they have to be
                // told of the loss before it is locked to tear the connection down
                if (!timeout) {
                    failPending(ex);
                }

                synchronized (this) {
                    try {
                        disconnect(!timeout, false);
                    } catch (final IOException ioe) {
                        ex.addSuppressed(ioe);
                        log.warn("Failed to disconnect", ioe);
                    }
                    log.debug("Disconnected");

                    boolean notified = false;
                    final Iterator<Entry<Long, Response>> iterator = this.response_map.entrySet().iterator();
                    while (iterator.hasNext()) {
                        final Response resp = iterator.next().getValue();
                        // a reply that has arrived stands, even if its caller has not taken it yet
                        if (!isComplete(resp)) {
                            resp.exception(ex);
                            notified = true;
                        }
                        iterator.remove();

                    }
                    if (notified) {
                        log.debug("Notified clients");
                    } else {
                        log.debug("Exception without a request pending", ex);
                    }
                    return;
                }
            }
        }

    }

    /**
     * Whether the receiver of the current connection has given up, so that nothing more arrives on it.
     *
     * @return true if the connection is lost
     */
    protected final boolean isConnectionLost() {
        final Thread lost = this.lostReceiver;
        return lost != null && lost == this.thread;
    }

    /**
     * Fails a response that has just been registered if the receiver gave up before there was anything here for
     * it to tell.
     *
     * @param response the response of a request about to be sent
     */
    protected final void failIfLost(final Response response) {
        if (isConnectionLost()) {
            response.exception(this.lossCause);
        }
    }

    /** Fails what is waited for, and what will be, on the connection that the calling receiver served. */
    private void failPending(final Exception cause) {
        this.lossCause = cause;
        this.lostReceiver = Thread.currentThread();
        connectionLost();
        for (final Response response : this.response_map.values()) {
            if (!isComplete(response)) {
                response.exception(cause);
            }
        }
    }

    /**
     * Called by the receiver when it gives up on the connection, before it locks the transport.
     */
    protected void connectionLost() {
    }

    /**
     * Whether a reply has arrived in full, so that losing the connection takes nothing from its caller.
     *
     * @param response the response of a request that is still waited for
     * @return whether the response is complete
     */
    protected boolean isComplete(final Response response) {
        return response.isReceived();
    }

    /*
     * Build a connection. Only one thread will ever call this method at
     * any one time. If this method throws an exception or the connect timeout
     * expires an encapsulating TransportException will be thrown from connect
     * and the transport will be in error.
     */

    /**
     * Establish the transport connection
     *
     * @throws Exception if the connection fails
     */
    protected abstract void doConnect() throws Exception;

    /** Creates a socket that will be closed if the caller abandons this connection attempt. */
    protected final Socket createSocket() throws IOException {
        return this.connector.newSocket();
    }

    /*
     * Tear down a connection. If the hard parameter is true, the diconnection
     * procedure should not initiate or wait for any outstanding requests on
     * this transport.
     */

    /**
     * Disconnect the transport connection
     *
     * @param hard if true, force immediate disconnection without waiting for pending requests
     * @param inUse whether the transport is currently in use
     * @return true if the disconnection was successful
     * @throws IOException if an I/O error occurs
     */
    protected abstract boolean doDisconnect(boolean hard, boolean inUse) throws IOException;

    /**
     * Connect the transport
     *
     * @param timeout the maximum time to wait for the connection in milliseconds
     * @return whether the transport was connected
     * @throws TransportException if the connection fails
     */
    public synchronized boolean connect(final long timeout) throws TransportException {
        switch (this.state) {
        case 0:
            break;
        case 3:
            return true;
        case 4:
            this.state = 6;
            throw new TransportException("Connection in error", this.te);
        case 5:
        case 6:
            return false;
        default:
            throw new TransportException("Invalid state: " + this.state);
        }

        final Thread t = new Thread(this, this.name);
        t.setDaemon(true);
        this.thread = t;
        this.te = null;
        this.state = 1;
        try {
            this.connector.connect(t, timeout);
            this.state = 3;
            return true;
        } catch (final TimeoutException e) {
            this.state = 0;
            throw new ConnectionTimeoutException("Connection timeout", e);
        } catch (final InterruptedException e) {
            this.state = 6;
            Thread.currentThread().interrupt();
            throw new TransportException(e);
        } catch (final ExecutionException e) {
            if (e.getCause() instanceof SocketTimeoutException) {
                this.state = 0;
                throw new ConnectionTimeoutException(e.getCause());
            }
            this.te = new TransportException(e.getCause());
            this.state = 4;
            throw this.te;
        } finally {
            if (this.state != 3) {
                this.thread = null;
                if (this.state == 1) {
                    this.state = 0;
                }
            }
        }
    }

    /**
     * Disconnect the transport
     *
     * @param hard if true, disconnect immediately without waiting for outstanding requests
     * @return whether connection was in use
     * @throws IOException if an I/O error occurs during disconnection
     */
    public synchronized boolean disconnect(final boolean hard) throws IOException {
        return disconnect(hard, true);
    }

    /**
     * Disconnect the transport
     *
     * @param hard if true, disconnect immediately without waiting for outstanding requests
     * @param inUse whether the caller is holding a usage reference on the transport
     * @return whether connection was in use
     * @throws IOException if an I/O error occurs during disconnection
     */
    public synchronized boolean disconnect(boolean hard, final boolean inUse) throws IOException {
        IOException ioe = null;

        switch (this.state) {
        case 0: /* not connected - just return */
        case 5:
        case 6:
            return false;
        case 2:
            hard = true;
        case 3: /* connected - go ahead and disconnect */
            if (this.response_map.size() != 0 && !hard && inUse) {
                break; /* outstanding requests */
            }
            try {
                this.state = 5;
                final boolean wasInUse = doDisconnect(hard, inUse);
                this.state = 6;
                return wasInUse;
            } catch (final IOException ioe0) {
                this.state = 6;
                ioe = ioe0;
            }
        case 4: /* failed to connect - reset the transport */
            // thread is cleaned up by connect routine, joining it here causes a deadlock
            this.thread = null;
            this.state = 6;
            break;
        default:
            log.error("Invalid state: " + this.state);
            this.thread = null;
            this.state = 6;
            break;
        }

        if (ioe != null) {
            throw ioe;
        }

        return false;
    }

    @Override
    public void run() {
        if (this.connector.run(this::doConnect)) {
            loop();
        }
    }

    @Override
    public String toString() {
        return this.name;
    }

}
