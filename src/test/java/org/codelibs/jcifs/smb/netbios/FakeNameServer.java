/* org.codelibs.jcifs.smb smb client library in Java
 * Copyright (C) 2000  "Michael B. Allen" <jcifs at samba dot org>
 *                     "Christopher R. Hertel" <jcifs at samba dot org>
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

package org.codelibs.jcifs.smb.netbios;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mockConstruction;

import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.mockito.MockedConstruction;

/**
 * Stands in for the socket of a name service client, whose port cannot be chosen: each request is answered with the
 * replies set for it, under the request's own transaction ID and name.
 */
public class FakeNameServer {

    /** A reply from its flags on, and the data of its one resource record. */
    public record Reply(int flags, byte[] data) {
    }

    private final BlockingQueue<byte[]> received = new LinkedBlockingQueue<>();
    private final List<Reply> replies = new ArrayList<>();

    /** @return a SERVER FAILURE reply that still carries an address */
    public static Reply serverFailure() {
        return new Reply(0x8402, new byte[] { 0, 0, (byte) 192, 0, 2, 7 });
    }

    /** @return a positive reply, naming 192.0.2.7 */
    public static Reply address() {
        return new Reply(0x8400, new byte[] { 0, 0, (byte) 192, 0, 2, 7 });
    }

    /** @return a WAIT FOR ACKNOWLEDGEMENT reply, whose data are the flags of the request */
    public static Reply waitAcknowledgement() {
        return new Reply(0xBC00, new byte[] { 0x01, 0x00 });
    }

    /**
     * @param next
     *            what the next requests are each answered with, in this order
     */
    public synchronized void answer(final Reply... next) {
        this.replies.clear();
        this.replies.addAll(List.of(next));
    }

    /** @return mocks in place of the datagram sockets created on this thread until closed */
    public MockedConstruction<DatagramSocket> sockets() {
        return mockConstruction(DatagramSocket.class, (socket, context) -> {
            doAnswer(call -> {
                send(call.getArgument(0));
                return null;
            }).when(socket).send(any());
            doAnswer(call -> {
                receive(call.getArgument(0));
                return null;
            }).when(socket).receive(any());
        });
    }

    private synchronized void send(final DatagramPacket request) {
        final byte[] query = request.getData().clone();
        final List<Reply> answers = List.copyOf(this.replies);
        new Thread(() -> {
            for (final Reply reply : answers) {
                this.received.add(packet(query, reply));
                try {
                    // the client drops what arrives before it has looked at the reply before
                    Thread.sleep(500);
                } catch (final InterruptedException e) {
                    return;
                }
            }
        }).start();
    }

    private void receive(final DatagramPacket into) throws Exception {
        final byte[] next = this.received.poll(5, TimeUnit.SECONDS);
        if (next == null) {
            throw new SocketTimeoutException();
        }
        System.arraycopy(next, 0, into.getData(), 0, next.length);
        into.setLength(next.length);
    }

    private static byte[] packet(final byte[] query, final Reply reply) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(query, 0, 2); // the transaction ID
        out.write(reply.flags() >> 8);
        out.write(reply.flags());
        out.writeBytes(new byte[] { 0, 0, 0, 1, 0, 0, 0, 0 }); // one answer
        int end = 12;
        while (query[end] != 0) {
            end += (query[end] & 0xFF) + 1;
        }
        out.write(query, 12, end + 1 - 12); // the name asked for
        out.writeBytes(new byte[] { 0, 0x20, 0, 1, 0, 0, 0x01, 0x2C }); // NB, IN, time to live
        out.write(0);
        out.write(reply.data().length);
        out.writeBytes(reply.data());
        return out.toByteArray();
    }
}
