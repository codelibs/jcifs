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
package org.codelibs.jcifs.smb.it.env;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A TCP relay the tests can put in front of the SMB server so a connection can
 * be dropped on demand.
 *
 * <p>
 * Connecting a client through the relay and calling {@link #dropConnections()}
 * reproduces what an idle firewall or a restarted server does to a live SMB
 * connection: both ends go away without a protocol-level goodbye. Nothing else
 * in the harness can produce that, because the server itself has to stay up for
 * the client to reconnect to.
 * </p>
 *
 * <p>
 * It listens on the loopback interface only, unless asked otherwise, on a port
 * the operating system picks, so it never collides with the SMB port the
 * backends use.
 * </p>
 */
public final class TcpRelay implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(TcpRelay.class);

    private static final int BUFFER_BYTES = 8192;

    private final ServerSocket listener;
    private final String targetHost;
    private final int targetPort;

    /**
     * Every socket of every connection relayed so far. Sockets that close on their own are left in the list, which
     * costs nothing for a relay that lives for one test and keeps {@link #dropConnections()} free of bookkeeping.
     */
    private final List<Socket> relayed = Collections.synchronizedList(new ArrayList<>());

    private volatile boolean closed;

    private final AtomicInteger accepted = new AtomicInteger();

    /** How many of those connections have ended. */
    private final AtomicInteger ended = new AtomicInteger();

    /** Guards {@link #holdingReplies}; pumps carrying server bytes wait on it while replies are held. */
    private final Object replyGate = new Object();

    private boolean holdingReplies;

    /** How much of the next data the server sends gets through before replies are held, or 0 for no such split. */
    private final AtomicInteger leadBytes = new AtomicInteger();

    /** Set while the next piece of server data is to be altered on its way through. */
    private final AtomicBoolean corruptNextReply = new AtomicBoolean();

    /** Set while the connection is to be closed as soon as the next data from the server has been passed on. */
    private final AtomicBoolean closeAfterNextReply = new AtomicBoolean();

    /** Sees, and may alter, each message of connections accepted while it is set. */
    private volatile BiConsumer<Boolean, byte[]> inspector;

    private TcpRelay(final String targetHost, final int targetPort, final boolean allInterfaces) throws IOException {
        this.targetHost = targetHost;
        this.targetPort = targetPort;
        this.listener = allInterfaces ? new ServerSocket(0) : new ServerSocket(0, 0, InetAddress.getLoopbackAddress());
    }

    /**
     * Starts a relay forwarding to the given server.
     *
     * @param host the server to forward to
     * @param port the port to forward to
     * @return the running relay, which the caller closes
     * @throws IOException if the listening socket cannot be opened
     */
    public static TcpRelay to(final String host, final int port) throws IOException {
        return start(new TcpRelay(host, port, false));
    }

    /**
     * Like {@link #to(String, int)}, but also reachable by the machine's own name, for a client that is led there by a
     * DFS link naming it.
     *
     * @param host the server to forward to
     * @param port the port to forward to
     * @return the running relay, which the caller closes
     * @throws IOException if the listening socket cannot be opened
     */
    public static TcpRelay onAllInterfaces(final String host, final int port) throws IOException {
        return start(new TcpRelay(host, port, true));
    }

    private static TcpRelay start(final TcpRelay relay) {
        final Thread accepting = new Thread(relay::acceptLoop, "smb-it-relay-accept");
        accepting.setDaemon(true);
        accepting.start();
        return relay;
    }

    /**
     * The loopback address clients connect to, ready to put in a URL.
     *
     * <p>
     * Taken from the socket rather than written out as a literal, because a JVM
     * that prefers IPv6 binds {@code ::1} where another binds {@code 127.0.0.1}.
     * </p>
     *
     * @return the address, bracketed if it is an IPv6 one
     */
    public String host() {
        final InetAddress bound = this.listener.getInetAddress();
        final String address = (bound.isAnyLocalAddress() ? InetAddress.getLoopbackAddress() : bound).getHostAddress();
        return address.indexOf(':') >= 0 ? "[" + address + "]" : address;
    }

    /**
     * @return the loopback port clients connect to
     */
    public int port() {
        return this.listener.getLocalPort();
    }

    /**
     * @return how many connections have been made through this relay, so a test can tell whether a client reconnected
     */
    public int acceptedConnections() {
        return this.accepted.get();
    }

    /**
     * @return how many connections through this relay are still open, so a test can tell whether a client closed one
     *         it gave up on
     */
    public int openConnections() {
        return this.accepted.get() - this.ended.get();
    }

    /**
     * Closes every connection currently relayed, in both directions.
     *
     * <p>
     * The relay keeps listening, so a client that reconnects is served again.
     * </p>
     */
    public void dropConnections() {
        final List<Socket> live;
        synchronized (this.relayed) {
            live = new ArrayList<>(this.relayed);
            this.relayed.clear();
        }
        live.forEach(TcpRelay::closeQuietly);
    }

    /**
     * Closes one relayed connection, in both directions, leaving the others up.
     *
     * @param number which one, counted from 0 in the order they were accepted, since the last {@link #dropConnections()}
     */
    public void dropConnection(final int number) {
        final List<Socket> pair;
        synchronized (this.relayed) {
            pair = new ArrayList<>(this.relayed.subList(2 * number, 2 * number + 2));
        }
        pair.forEach(TcpRelay::closeQuietly);
    }

    /**
     * Stops passing on what the server sends, on every connection, until {@link #releaseReplies()}.
     *
     * <p>
     * Requests still reach the server and it still answers; the answers wait in the relay. To the client that is a
     * server that has gone quiet with the connection still up - the one shape in which a caller can only wait,
     * because nothing on the wire tells it to give up. New connections are held the same way.
     * </p>
     */
    public void holdReplies() {
        synchronized (this.replyGate) {
            this.holdingReplies = true;
        }
    }

    /**
     * @return whether replies are being held, which after {@link #holdRepliesAfter(int)} says the client has been sent
     *         the first part of one
     */
    public boolean isHoldingReplies() {
        synchronized (this.replyGate) {
            return this.holdingReplies;
        }
    }

    /**
     * Passes on everything held back by {@link #holdReplies()}, in order, and stops holding.
     */
    public void releaseReplies() {
        synchronized (this.replyGate) {
            this.holdingReplies = false;
            this.replyGate.notifyAll();
        }
    }

    /**
     * Passes on the first bytes of the next data the server sends and then holds replies, so that the client is left
     * part way through reading one until {@link #releaseReplies()}.
     *
     * @param bytes how many bytes to let through, counting the 4 byte session header
     */
    public void holdRepliesAfter(final int bytes) {
        this.leadBytes.set(bytes);
    }

    /**
     * Flips one bit in the last byte of the next data the server sends, leaving its length as it was. To the client
     * that is a reply that is well formed but is not the one the server signed. An interim reply on its own is
     * passed over: it carries no signature, so altering it changes nothing a client could check.
     */
    public void corruptNextReply() {
        this.corruptNextReply.set(true);
    }

    /**
     * Closes the connection right after the next data the server sends has been passed on, so that the client has the
     * whole reply and then the end of the connection, with nothing in between.
     */
    public void closeAfterNextReply() {
        this.closeAfterNextReply.set(true);
    }

    /**
     * Hands every message of connections made from now on to the given consumer before passing it on. The first
     * argument says whether the server sent it, the second is the message without its 4 byte session header; what the
     * consumer leaves in the array is what gets forwarded.
     *
     * @param messages the consumer, called from the relay threads
     */
    public void inspectMessages(final BiConsumer<Boolean, byte[]> messages) {
        this.inspector = messages;
    }

    @Override
    public void close() {
        this.closed = true;
        closeQuietly(this.listener);
        releaseReplies();
        dropConnections();
    }

    private void acceptLoop() {
        while (!this.closed) {
            Socket client = null;
            Socket server = null;
            try {
                client = this.listener.accept();
                server = new Socket(this.targetHost, this.targetPort);
                this.relayed.add(client);
                this.relayed.add(server);
                // counted once it can be dropped
                this.accepted.incrementAndGet();
                pump(client, server, false);
                pump(server, client, true);
            } catch (final IOException e) {
                closeQuietly(client);
                closeQuietly(server);
                if (this.closed) {
                    return;
                }
                // Failing to reach the server is transient. Giving up here would leave the listener accepting
                // connections that are never forwarded, and the client would then wait out its response timeout
                // instead of failing, turning a blip into a test that hangs.
                log.debug("Relay could not establish a connection", e);
            }
        }
    }

    private void pump(final Socket from, final Socket to, final boolean carriesReplies) {
        final Thread pumping = new Thread(() -> {
            final byte[] buffer = new byte[BUFFER_BYTES];
            try {
                final InputStream in = from.getInputStream();
                final OutputStream out = to.getOutputStream();
                final BiConsumer<Boolean, byte[]> messages = this.inspector;
                if (messages != null) {
                    pumpMessages(new DataInputStream(in), to, carriesReplies, messages);
                    return;
                }
                int read;
                while ((read = in.read(buffer)) != -1) {
                    int sent = 0;
                    if (carriesReplies) {
                        awaitReplyRelease();
                        if (!isLoneInterimReply(buffer, read) && this.corruptNextReply.compareAndSet(true, false)) {
                            buffer[read - 1] ^= 1;
                        }
                        // an interim reply only announces the one to be split
                        final int lead = isLoneInterimReply(buffer, read) ? 0 : this.leadBytes.getAndSet(0);
                        if (lead > 0 && lead < read) {
                            // held before the client can see anything, so that a release cannot come first
                            holdReplies();
                            out.write(buffer, 0, lead);
                            out.flush();
                            sent = lead;
                            awaitReplyRelease();
                        }
                    }
                    // decided before the client can see the reply, so that arming it then concerns the next one.
                    // An interim reply is not the answer, which is still to come
                    final boolean last =
                            carriesReplies && !isLoneInterimReply(buffer, read) && this.closeAfterNextReply.compareAndSet(true, false);
                    out.write(buffer, sent, read - sent);
                    out.flush();
                    if (last) {
                        // an orderly end rather than a reset, which could take the reply with it
                        to.shutdownOutput();
                        return;
                    }
                }
            } catch (final IOException e) {
                log.trace("Relayed connection ended", e);
            } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                closeQuietly(from);
                closeQuietly(to);
                // counted on the client's side only, so once for each connection
                if (!carriesReplies) {
                    this.ended.incrementAndGet();
                }
            }
        }, "smb-it-relay-pump-" + port());
        pumping.setDaemon(true);
        pumping.start();
    }

    private void pumpMessages(final DataInputStream in, final Socket to, final boolean carriesReplies,
            final BiConsumer<Boolean, byte[]> messages) throws IOException, InterruptedException {
        final OutputStream out = to.getOutputStream();
        while (true) {
            final int header;
            try {
                header = in.readInt();
            } catch (final EOFException e) {
                return;
            }
            final byte[] message = new byte[header & 0xFFFFFF];
            in.readFully(message);
            messages.accept(carriesReplies, message);
            final byte[] framed = new byte[4 + message.length];
            framed[0] = (byte) (header >>> 24);
            framed[1] = (byte) (header >>> 16);
            framed[2] = (byte) (header >>> 8);
            framed[3] = (byte) header;
            System.arraycopy(message, 0, framed, 4, message.length);
            if (carriesReplies) {
                awaitReplyRelease();
            }
            final boolean last =
                    carriesReplies && !isLoneInterimReply(framed, framed.length) && this.closeAfterNextReply.compareAndSet(true, false);
            out.write(framed);
            out.flush();
            if (last) {
                to.shutdownOutput();
                return;
            }
        }
    }

    /**
     * Whether the data is a single SMB2 message with status STATUS_PENDING: a 4 byte session header, then the
     * status at offset 8 of the SMB2 header.
     */
    private static boolean isLoneInterimReply(final byte[] data, final int length) {
        if (length < 16 || length != 4 + ((data[1] & 0xFF) << 16 | (data[2] & 0xFF) << 8 | data[3] & 0xFF)) {
            return false;
        }
        return data[12] == 0x03 && data[13] == 0x01 && data[14] == 0 && data[15] == 0;
    }

    private void awaitReplyRelease() throws InterruptedException {
        synchronized (this.replyGate) {
            while (this.holdingReplies) {
                this.replyGate.wait();
            }
        }
    }

    private static void closeQuietly(final ServerSocket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (final IOException e) {
                log.trace("Failed to close the relay listener", e);
            }
        }
    }

    private static void closeQuietly(final Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (final IOException e) {
                log.trace("Failed to close a relayed socket", e);
            }
        }
    }
}
