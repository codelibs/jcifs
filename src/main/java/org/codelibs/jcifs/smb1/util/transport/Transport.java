package org.codelibs.jcifs.smb1.util.transport;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.util.HashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

import org.codelibs.jcifs.smb.internal.util.TransportConnector;
import org.codelibs.jcifs.smb1.util.LogStream;

/**
 * This class simplifies communication for protocols that support
 * multiplexing requests. It encapsulates a stream and some protocol
 * knowledge (provided by a concrete subclass) so that connecting,
 * disconnecting, sending, and receiving can be syncronized
 * properly. Apparatus is provided to send and receive requests
 * concurrently.
 */

public abstract class Transport implements Runnable {

    /**
     * Default constructor for Transport.
     */
    public Transport() {
        // Default constructor
    }

    static int id = 0;
    static LogStream log = LogStream.getInstance();

    /**
     * Reads exactly len bytes from the input stream into the buffer.
     *
     * @param in the input stream to read from
     * @param b the buffer to read into
     * @param off the offset in the buffer to start writing
     * @param len the number of bytes to read
     * @return the number of bytes actually read
     * @throws IOException if an I/O error occurs
     */
    public static int readn(final InputStream in, final byte[] b, final int off, final int len) throws IOException {
        int i = 0, n = -5;

        while (i < len) {
            n = in.read(b, off + i, len - i);
            if (n <= 0) {
                break;
            }
            i += n;
        }

        return i;
    }

    /* state values
     * 0 - not connected
     * 1 - connecting
     * 2 - run connected
     * 3 - connected
     * 4 - error
     */
    int state = 0;

    String name = "Transport" + id++;
    volatile Thread thread;
    TransportException te;
    private final TransportConnector connector = new TransportConnector();
    private final Object readLock = new Object();

    /**
     * Map of pending requests to their corresponding responses.
     */
    protected HashMap response_map = new HashMap(4);

    /**
     * Creates a key for the specified request for response matching.
     *
     * @param request the request to create a key for
     * @throws IOException if an I/O error occurs
     */
    protected abstract void makeKey(Request request) throws IOException;

    /**
     * Reads and returns the key of the next message without consuming it.
     *
     * @return the request key of the next message
     * @throws IOException if an I/O error occurs
     */
    protected abstract Request peekKey() throws IOException;

    /**
     * Sends a request to the remote endpoint.
     *
     * @param request the request to send
     * @throws IOException if an I/O error occurs
     */
    protected abstract void doSend(Request request) throws IOException;

    /**
     * Receives a response from the remote endpoint.
     *
     * @param response the response object to populate
     * @throws IOException if an I/O error occurs
     */
    protected abstract void doRecv(Response response) throws IOException;

    /**
     * Skips an unexpected or unrecognized message.
     *
     * @throws IOException if an I/O error occurs
     */
    protected abstract void doSkip() throws IOException;

    /**
     * Sends a request and waits for the corresponding response.
     *
     * @param request the request to send
     * @param response the response object to populate
     * @param timeout the maximum time to wait for the response in milliseconds
     * @throws IOException if an I/O error occurs during communication
     */
    public synchronized void sendrecv(final Request request, final Response response, long timeout) throws IOException {
        makeKey(request);
        response.isReceived = false;
        try {
            response_map.put(request, response);
            doSend(request);
            response.expiration = System.currentTimeMillis() + timeout;
            while (!response.isReceived) {
                wait(timeout);
                timeout = response.expiration - System.currentTimeMillis();
                if (timeout <= 0) {
                    throw new TransportException(name + " timedout waiting for response to " + request);
                }
            }
        } catch (final IOException ioe) {
            if (LogStream.level > 2) {
                ioe.printStackTrace(log);
            }
            try {
                disconnect(true);
            } catch (final IOException ioe2) {
                ioe2.printStackTrace(log);
            }
            throw ioe;
        } catch (final InterruptedException ie) {
            throw new TransportException(ie);
        } finally {
            response_map.remove(request);
        }
    }

    private void loop() {
        while (thread == Thread.currentThread()) {
            try {
                final Request key;
                // A disconnect can replace the receiver while a read on the old socket is unwinding.
                synchronized (this.readLock) {
                    if (thread != Thread.currentThread()) {
                        return;
                    }
                    key = peekKey();
                }
                if (key == null) {
                    throw new IOException("end of stream");
                }
                synchronized (this) {
                    if (thread != Thread.currentThread()) {
                        return;
                    }
                    final Response response = (Response) response_map.get(key);
                    if (response == null) {
                        if (LogStream.level >= 4) {
                            log.println("Invalid key, skipping message");
                        }
                        doSkip();
                    } else {
                        doRecv(response);
                        response.isReceived = true;
                        notifyAll();
                    }
                }
            } catch (final Exception ex) {
                final String msg = ex.getMessage();
                final boolean timeout = msg != null && msg.equals("Read timed out");
                /* If just a timeout, try to disconnect gracefully
                 */
                final boolean hard = !timeout;

                if (!timeout && LogStream.level >= 3) {
                    ex.printStackTrace(log);
                }

                synchronized (this) {
                    if (thread != Thread.currentThread()) {
                        return;
                    }
                    try {
                        disconnect(hard);
                    } catch (final IOException ioe) {
                        ioe.printStackTrace(log);
                    }
                }
            }
        }
    }

    /* Build a connection. Only one thread will ever call this method at
     * any one time. If this method throws an exception or the connect timeout
     * expires an encapsulating TransportException will be thrown from connect
     * and the transport will be in error.
     */

    /**
     * Establishes a connection to the remote endpoint.
     *
     * @throws Exception if the connection fails
     */
    protected abstract void doConnect() throws Exception;

    /** Creates a socket that will be closed if the caller abandons this connection attempt. */
    protected final Socket createSocket() throws IOException {
        return this.connector.newSocket();
    }

    /* Tear down a connection. If the hard parameter is true, the diconnection
     * procedure should not initiate or wait for any outstanding requests on
     * this transport.
     */

    /**
     * Tears down the connection to the remote endpoint.
     *
     * @param hard if true, disconnect immediately without waiting for outstanding requests
     * @throws IOException if an I/O error occurs
     */
    protected abstract void doDisconnect(boolean hard) throws IOException;

    /**
     * Establishes a connection to the remote endpoint.
     *
     * @param timeout the maximum time to wait for the connection in milliseconds
     * @throws TransportException if the connection fails or times out
     */
    public synchronized void connect(final long timeout) throws TransportException {
        switch (state) {
        case 0:
            break;
        case 3:
            return;
        case 4:
            state = 0;
            throw new TransportException("Connection in error", te);
        default:
            throw new TransportException("Invalid state: " + state);
        }

        thread = new Thread(this, name);
        thread.setDaemon(true);
        te = null;
        state = 1;
        try {
            this.connector.connect(thread, timeout);
            state = 3;
        } catch (final TimeoutException e) {
            throw new TransportException("Connection timeout", e);
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new TransportException(e);
        } catch (final ExecutionException e) {
            te = new TransportException(e.getCause());
            state = 4;
            throw te;
        } finally {
            if (state != 3) {
                thread = null;
                if (state == 1) {
                    state = 0;
                }
            }
        }
    }

    /**
     * Disconnects from the remote endpoint.
     *
     * @param hard if true, disconnect immediately without waiting for outstanding requests
     * @throws IOException if an I/O error occurs during disconnection
     */
    public synchronized void disconnect(boolean hard) throws IOException {
        IOException ioe = null;

        switch (state) {
        case 0: /* not connected - just return */
            return;
        case 2:
            hard = true;
        case 3: /* connected - go ahead and disconnect */
            if (response_map.size() != 0 && !hard) {
                break; /* outstanding requests */
            }
            try {
                doDisconnect(hard);
            } catch (final IOException ioe0) {
                ioe = ioe0;
            }
        case 4: /* in error - reset the transport */
            thread = null;
            state = 0;
            break;
        default:
            if (LogStream.level >= 1) {
                log.println("Invalid state: " + state);
            }
            thread = null;
            state = 0;
            break;
        }

        if (ioe != null) {
            throw ioe;
        }
    }

    @Override
    public void run() {
        if (this.connector.run(() -> {
            synchronized (this.readLock) {
                doConnect();
            }
        })) {
            loop();
        }
    }

    @Override
    public String toString() {
        return name;
    }
}
