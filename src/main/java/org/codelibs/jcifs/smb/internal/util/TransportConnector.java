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
package org.codelibs.jcifs.smb.internal.util;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.Socket;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Coordinates the caller of connect with the transport's receive thread. The caller holds the transport
 * monitor throughout connect, so the worker must be able to finish using only this separate monitor.
 */
public final class TransportConnector {

    private static final Logger log = LoggerFactory.getLogger(TransportConnector.class);

    private Thread worker;
    private Socket pendingSocket;
    private boolean cancelled;
    private Throwable failure;

    /** The negotiation performed by the receive thread before it starts receiving ordinary responses. */
    @FunctionalInterface
    public interface Negotiation {
        void connect() throws Exception;
    }

    /**
     * A retry must wait for the previous worker to finish using the transport's buffers and streams.
     * Both that wait and the new negotiation count against the same timeout.
     */
    public synchronized void connect(final Thread thread, final long timeout)
            throws InterruptedException, TimeoutException, ExecutionException {
        if (timeout < 0) {
            throw new IllegalArgumentException("Negative connection timeout");
        }
        final long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout);
        awaitCompletion(timeout, deadline);

        this.cancelled = false;
        this.failure = null;
        // run() takes this monitor first, so the worker cannot proceed until it has been registered.
        thread.start();
        this.worker = thread;
        try {
            awaitCompletion(timeout, deadline);
        } catch (final InterruptedException | TimeoutException e) {
            if (this.worker != null) {
                this.cancelled = true;
                thread.interrupt();
                // Interrupt alone does not unblock a platform thread in Socket.connect or read.
                if (this.pendingSocket != null) {
                    try {
                        this.pendingSocket.close();
                    } catch (final IOException ioe) {
                        e.addSuppressed(ioe);
                    }
                }
                throw e;
            }
            // Completion won the race with interruption. Keep the connection and preserve the interrupt.
            Thread.currentThread().interrupt();
        }
        if (this.failure instanceof final Error error) {
            throw error;
        }
        if (this.failure != null) {
            throw new ExecutionException(this.failure);
        }
    }

    private void awaitCompletion(final long timeout, final long deadline) throws InterruptedException, TimeoutException {
        while (this.worker != null) {
            if (timeout == 0) {
                wait();
            } else {
                final long remaining = deadline - System.nanoTime();
                if (remaining <= 0) {
                    throw new TimeoutException("Connection timeout");
                }
                TimeUnit.NANOSECONDS.timedWait(this, remaining);
            }
        }
    }

    /** Registers the socket before any blocking I/O, including on a port or NetBIOS name retry. */
    public synchronized Socket newSocket() throws IOException {
        if (this.cancelled || Thread.currentThread() != this.worker) {
            throw new InterruptedIOException("Connection cancelled");
        }
        this.pendingSocket = new Socket();
        return this.pendingSocket;
    }

    /** Returns true only if the caller accepted this worker's connection. */
    public boolean run(final Negotiation negotiation) {
        synchronized (this) {
            if (Thread.currentThread() != this.worker) {
                return false;
            }
            if (this.cancelled) {
                this.worker = null;
                notifyAll();
                return false;
            }
        }
        Throwable error = null;
        try {
            negotiation.connect();
        } catch (final Exception | Error e) {
            error = e;
        }
        final boolean abandoned;
        synchronized (this) {
            abandoned = this.cancelled;
            this.failure = abandoned ? null : error;
            this.pendingSocket = null;
            this.worker = null;
            notifyAll();
        }
        if (abandoned && error != null) {
            log.debug("Abandoned negotiation failed on {}", Thread.currentThread().getName(), error);
        }
        return !abandoned && error == null;
    }
}
