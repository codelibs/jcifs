/*
 * © 2026 Courville Software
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
package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2Request;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2ReadRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2ReadResponse;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteResponse;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.codelibs.jcifs.smb.util.transport.Request;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** Real request encoding, credit accounting and file readers and writers against a fake SMB2 peer. */
class SmbAdaptiveReadTest {
    private static final int CREDIT = 65536;
    private static final int MIB = 16 * CREDIT;

    private static Field field(Class<?> type, String name) throws Exception {
        Field field = type.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private static byte content(long offset) {
        return (byte) ((offset * 31) ^ (offset >> 8) ^ (offset >> 17));
    }

    private static final class Peer extends SmbTransportImpl {
        final Configuration config;
        final Semaphore permits;
        final List<Long> ids = Collections.synchronizedList(new ArrayList<>());
        volatile int grant = -1;
        volatile long fileSize = 10L * MIB + 137;
        volatile CountDownLatch entered;
        volatile CountDownLatch respond;
        volatile long replyDelayMillis;
        final byte[] written = new byte[4 * MIB];
        /** Length and RemainingBytes of each WRITE, as encoded. */
        final List<int[]> writes = Collections.synchronizedList(new ArrayList<>());

        Peer(int credits) throws Exception {
            this(context(), credits);
        }

        private Peer(CIFSContext context, int credits) throws Exception {
            super(context, null, 445, null, 0, false);
            this.config = context.getConfig();
            field(SmbTransportImpl.class, "smb2").setBoolean(this, true);
            this.permits = (Semaphore) field(SmbTransportImpl.class, "credits").get(this);
            this.permits.drainPermits();
            this.permits.release(credits);
        }

        private static CIFSContext context() {
            Configuration config = mock(Configuration.class);
            when(config.getMaximumBufferSize()).thenReturn(0x101000);
            when(config.getResponseTimeout()).thenReturn(1000);
            CIFSContext context = mock(CIFSContext.class);
            when(context.getConfig()).thenReturn(config);
            return context;
        }

        @Override
        public boolean isDisconnected() {
            return false;
        }

        /** Checks the encoded charge against the payload length and that no message id is used twice. */
        private int checkCharge(ServerMessageBlock2Request<?> request, byte[] wire) {
            int length = SMBUtil.readInt4(wire, 68);
            int charge = SMBUtil.readInt2(wire, 6);
            assertEquals((length - 1) / CREDIT + 1, charge);
            assertEquals(charge, request.getCreditCost());
            synchronized (this.ids) {
                for (int i = 0; i < charge; i++) {
                    long id = request.getMid() + i;
                    assertFalse(this.ids.contains(id), "Message ID reused: " + id);
                    this.ids.add(id);
                }
            }
            return charge;
        }

        private byte[] replyHeader(ServerMessageBlock2Request<?> request, int command, int charge, int size) {
            byte[] reply = new byte[size];
            reply[0] = (byte) 0xFE;
            reply[1] = 'S';
            reply[2] = 'M';
            reply[3] = 'B';
            SMBUtil.writeInt2(64, reply, 4);
            SMBUtil.writeInt2(charge, reply, 6);
            SMBUtil.writeInt2(command, reply, 12);
            SMBUtil.writeInt2(this.grant < 0 ? charge : this.grant, reply, 14);
            SMBUtil.writeInt4(1, reply, 16); // server-to-client
            SMBUtil.writeInt8(request.getMid(), reply, 24);
            SMBUtil.writeInt2(17, reply, 64);
            return reply;
        }

        private void receiveWrite(Smb2WriteRequest write) throws IOException {
            byte[] wire = new byte[write.size()];
            write.encode(wire, 0);
            int length = SMBUtil.readInt4(wire, 68);
            int charge = checkCharge(write, wire);
            System.arraycopy(wire, SMBUtil.readInt2(wire, 66), this.written, (int) SMBUtil.readInt8(wire, 72), length);
            this.writes.add(new int[] { length, SMBUtil.readInt4(wire, 64 + 36) });
            byte[] reply = replyHeader(write, 9, charge, 80);
            SMBUtil.writeInt4(length, reply, 68);
            Smb2WriteResponse response = write.getResponse();
            response.decode(reply, 0);
            response.received();
        }

        @Override
        protected void doSend(Request request) throws IOException {
            if (request instanceof Smb2WriteRequest write) {
                receiveWrite(write);
                return;
            }
            Smb2ReadRequest read = (Smb2ReadRequest) request;
            byte[] wire = new byte[read.size()];
            read.encode(wire, 0);
            int length = SMBUtil.readInt4(wire, 68);
            int charge = checkCharge(read, wire);
            if (this.entered != null) {
                this.entered.countDown();
                try {
                    assertTrue(this.respond.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new InterruptedIOException();
                }
            }
            long offset = SMBUtil.readInt8(wire, 72);
            int count = (int) Math.max(0, Math.min(length, this.fileSize - offset));
            byte[] reply = replyHeader(read, 8, charge, 80 + count);
            reply[66] = 80;
            SMBUtil.writeInt4(count, reply, 68);
            for (int i = 0; i < count; i++) {
                reply[80 + i] = content(offset + i);
            }
            Smb2ReadResponse response = read.getResponse();
            if (this.replyDelayMillis == 0) {
                deliver(response, reply);
                return;
            }
            // Decoding marks the response received, so both happen later for the caller to have to wait.
            new Thread(() -> {
                try {
                    Thread.sleep(this.replyDelayMillis);
                    deliver(response, reply);
                } catch (IOException | InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            }).start();
        }

        private static void deliver(Smb2ReadResponse response, byte[] reply) throws IOException {
            response.decode(reply, 0);
            response.received();
        }

        Smb2ReadRequest request(int length) {
            Smb2ReadRequest request = new Smb2ReadRequest(this.config, new byte[16], new byte[length], 0);
            request.setReadLength(length);
            request.setAllowCreditAdjustment(true);
            return request;
        }

        Smb2ReadResponse read(Smb2ReadRequest request) throws IOException {
            // The negotiated LARGE_MTU connection stamps the charge before sendrecv.
            request.setCreditCharge(request.getCreditCost());
            return sendrecv(request, null, Collections.emptySet());
        }

        Smb2WriteResponse write(Smb2WriteRequest request) throws IOException {
            request.setCreditCharge(request.getCreditCost());
            return sendrecv(request, null, Collections.emptySet());
        }

        Smb2WriteRequest writeRequest(int length) {
            Smb2WriteRequest request = new Smb2WriteRequest(this.config, new byte[16]);
            request.setData(new byte[length], 0, length);
            request.setAllowCreditAdjustment(true);
            return request;
        }

        SmbFile file() throws Exception {
            final SmbTreeHandleImpl tree = mock(SmbTreeHandleImpl.class);
            when(tree.isSMB2()).thenReturn(true);
            when(tree.isCompressionNegotiated()).thenReturn(true);
            when(tree.getConfig()).thenReturn(this.config);
            when(tree.getReceiveBufferSize()).thenReturn(MIB);
            when(tree.getSendBufferSize()).thenReturn(MIB);
            final SmbFileHandleImpl handle = mock(SmbFileHandleImpl.class);
            when(handle.isValid()).thenReturn(true);
            when(handle.acquire()).thenReturn(handle);
            when(handle.getTree()).thenReturn(tree);
            when(handle.getFileId()).thenReturn(new byte[16]);
            when(tree.send(any(Smb2ReadRequest.class), any(RequestParam.class))).thenAnswer(call -> read(call.getArgument(0)));
            when(tree.send(any(Smb2WriteRequest.class), any(RequestParam.class))).thenAnswer(call -> write(call.getArgument(0)));
            SmbFile file = mock(SmbFile.class);
            when(file.getType()).thenReturn(SmbConstants.TYPE_FILESYSTEM);
            when(file.ensureTreeConnected()).thenReturn(tree);
            when(file.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(handle);
            return file;
        }
    }

    @Test
    void lengthsChargesAndMessageIdsFollowAvailableCredits() throws Exception {
        for (int credits : new int[] { 1, 2, 8, 16, 32 }) {
            try (Peer peer = new Peer(credits)) {
                Smb2ReadRequest first = peer.request(MIB);
                int expected = Math.min(16, credits);
                assertEquals(expected * CREDIT, peer.read(first).getDataLength());
                Smb2ReadRequest next = peer.request(MIB);
                peer.read(next);
                assertEquals(first.getMid() + expected, next.getMid());
                assertEquals(credits, peer.permits.availablePermits());
            }
        }
    }

    @Test
    void respectsRequestedLengthAndChangingServerGrants() throws Exception {
        try (Peer peer = new Peer(16)) {
            peer.grant = 2;
            assertEquals(MIB, peer.read(peer.request(MIB)).getDataLength());
            peer.grant = 8;
            assertEquals(2 * CREDIT, peer.read(peer.request(MIB)).getDataLength());
            peer.grant = 16;
            assertEquals(8 * CREDIT, peer.read(peer.request(MIB)).getDataLength());
            peer.grant = -1;
            assertEquals(MIB, peer.read(peer.request(MIB)).getDataLength());
            assertEquals(CREDIT + 17, peer.read(peer.request(CREDIT + 17)).getDataLength());
            peer.grant = 0;
            peer.read(peer.request(MIB));
            assertEquals(0, peer.permits.availablePermits());
        }
    }

    @Test
    @Timeout(5)
    void zeroCreditsTimesOutWithoutSendingOrInventingCredits() throws Exception {
        try (Peer peer = new Peer(0)) {
            when(peer.config.getResponseTimeout()).thenReturn(30);
            try {
                peer.read(peer.request(MIB));
                fail("Expected credit timeout");
            } catch (SmbException expected) {
                assertTrue(expected.getMessage().contains("credits"));
            }
            assertTrue(peer.ids.isEmpty());
            assertEquals(0, peer.permits.availablePermits());
        }
    }

    @Test
    @Timeout(10)
    void interruptedCreditWaitDoesNotBreakTheNextRequest() throws Exception {
        try (Peer peer = new Peer(0)) {
            Thread.currentThread().interrupt();
            try {
                assertThrows(InterruptedIOException.class, () -> peer.read(peer.request(CREDIT)));
                assertTrue(peer.ids.isEmpty());
                // The caller's cleanup, typically a CLOSE, still has to be able to wait for its reply.
                peer.permits.release();
                peer.replyDelayMillis = 50;
                assertEquals(CREDIT, peer.read(peer.request(CREDIT)).getDataLength());
                assertEquals(1, peer.permits.availablePermits());
            } finally {
                Thread.interrupted();
            }
        }
    }

    @Test
    @Timeout(10)
    void concurrentReadersWaitForOneCreditAndDoNotOverbook() throws Exception {
        final Peer peer = new Peer(1);
        ExecutorService executor = Executors.newFixedThreadPool(4);
        peer.entered = new CountDownLatch(1);
        peer.respond = new CountDownLatch(1);
        when(peer.config.getResponseTimeout()).thenReturn(5000);
        List<Future<Integer>> readers = new ArrayList<>();
        try {
            for (int i = 0; i < 4; i++) {
                readers.add(executor.submit(() -> {
                    int total = 0;
                    for (int j = 0; j < 10; j++) {
                        total += peer.read(peer.request(MIB)).getDataLength();
                    }
                    return total;
                }));
            }
            assertTrue(peer.entered.await(2, TimeUnit.SECONDS));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (peer.permits.getQueueLength() < 3 && System.nanoTime() < deadline) {
                Thread.yield();
            }
            assertEquals(3, peer.permits.getQueueLength(), "Other readers must wait without a reservation");
            assertEquals(1, peer.ids.size());
            assertEquals(0, peer.permits.availablePermits());
            peer.respond.countDown();
            for (Future<Integer> reader : readers) {
                assertEquals(10 * CREDIT, reader.get(5, TimeUnit.SECONDS).intValue());
            }
            assertEquals(1, peer.permits.availablePermits());
            assertEquals(40, peer.ids.size());
        } finally {
            peer.respond.countDown();
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS));
            peer.release();
        }
    }

    @Test
    void unnegotiatedReadKeepsReservedCharge() throws Exception {
        try (Peer peer = new Peer(1)) {
            when(peer.config.getResponseTimeout()).thenReturn(10);
            Smb2ReadRequest request = peer.request(MIB);
            assertThrows(SmbException.class, () -> peer.sendrecv(request, null, Collections.emptySet()));
            assertEquals(0, request.getCreditCharge());
            assertEquals(1, peer.permits.availablePermits());
        }
    }

    @Test
    void specialReadsKeepTheirOriginalCreditRequirement() throws Exception {
        try (Peer peer = new Peer(1)) {
            when(peer.config.getResponseTimeout()).thenReturn(10);
            for (int mode = 0; mode < 3; mode++) {
                Smb2ReadRequest request = peer.request(MIB);
                if (mode == 0)
                    request.setAllowCreditAdjustment(false);
                if (mode == 1)
                    request.setMinimumCount(MIB);
                if (mode == 2)
                    request.setReadFlags(Smb2ReadRequest.SMB2_READFLAG_READ_UNBUFFERED);
                try {
                    peer.read(request);
                    fail("Special read must retain its original length");
                } catch (SmbException expected) {
                    assertTrue(expected.getMessage().contains("credits"));
                }
                assertEquals(16, request.getCreditCost());
                assertEquals(1, peer.permits.availablePermits());
                assertTrue(peer.ids.isEmpty());
            }
        }
    }

    @Test
    @Timeout(10)
    void noTimeoutReadResumesWhenOneCreditArrives() throws Exception {
        final Peer peer = new Peer(0);
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            Future<Integer> reader = executor.submit(() -> {
                Smb2ReadRequest request = peer.request(MIB);
                request.setCreditCharge(request.getCreditCost());
                Smb2ReadResponse response = peer.sendrecv(request, null, Collections.singleton(RequestParam.NO_TIMEOUT));
                return response.getDataLength();
            });
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (!peer.permits.hasQueuedThreads() && System.nanoTime() < deadline) {
                Thread.yield();
            }
            assertTrue(peer.permits.hasQueuedThreads());
            assertFalse(reader.isDone());
            peer.permits.release(); // A grant from another in-flight request.
            assertEquals(CREDIT, reader.get(2, TimeUnit.SECONDS).intValue());
            assertEquals(1, peer.permits.availablePermits());
        } finally {
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS));
            peer.release();
        }
    }

    private static byte[] expectedDigest(long size) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (long i = 0; i < size; i++) {
            digest.update(content(i));
        }
        return digest.digest();
    }

    @Test
    void streamShortReadsPreserveContentAndEof() throws Exception {
        for (int credits : new int[] { 1, 2, 8, 16 }) {
            try (Peer peer = new Peer(credits); SmbFileInputStream stream = new SmbFileInputStream(peer.file())) {
                MessageDigest actual = MessageDigest.getInstance("SHA-256");
                byte[] buffer = new byte[MIB + 23];
                int count;
                long total = 0;
                while ((count = stream.read(buffer, 23, MIB)) != -1) {
                    assertTrue(count > 0);
                    actual.update(buffer, 23, count);
                    total += count;
                }
                assertEquals(peer.fileSize, total);
                assertArrayEquals(expectedDigest(peer.fileSize), actual.digest());
                assertEquals(-1, stream.read(buffer));
                assertEquals(credits, peer.permits.availablePermits());
            }
        }
    }

    @Test
    void randomAccessShortReadsPreserveContentAndSeek() throws Exception {
        try (Peer peer = new Peer(2); SmbRandomAccessFile file = new SmbRandomAccessFile(peer.file(), "r")) {
            byte[] buffer = new byte[MIB + 23];
            MessageDigest actual = MessageDigest.getInstance("SHA-256");
            int count;
            long total = 0;
            while ((count = file.read(buffer, 23, MIB)) != -1) {
                assertTrue(count > 0);
                actual.update(buffer, 23, count);
                total += count;
                assertEquals(total, file.getFilePointer());
            }
            assertEquals(peer.fileSize, total);
            assertArrayEquals(expectedDigest(peer.fileSize), actual.digest());
            file.seek(MIB + 19);
            assertEquals(211, file.read(buffer, 23, 211));
            for (int i = 0; i < 211; i++) {
                assertEquals(content(MIB + 19 + i), buffer[23 + i]);
            }
            assertEquals(MIB + 230, file.getFilePointer());
        }
    }

    private static void assertContent(byte[] buffer, int length, long offset) {
        for (int i = 0; i < length; i++) {
            if (buffer[i] != content(offset + i)) {
                fail("Wrong byte at " + i);
            }
        }
    }

    @Test
    void streamReadFillsTheBufferWhenCreditsRunShort() throws Exception {
        for (int length : new int[] { 3 * CREDIT + 5, MIB, 2 * MIB }) {
            try (Peer peer = new Peer(2); SmbFileInputStream stream = new SmbFileInputStream(peer.file())) {
                byte[] buffer = new byte[length];
                assertEquals(length, stream.read(buffer));
                assertContent(buffer, length, 0);
                assertEquals(2, peer.permits.availablePermits());
            }
        }
    }

    @Test
    void randomAccessReadFillsTheBufferWhenCreditsRunShort() throws Exception {
        try (Peer peer = new Peer(2); SmbRandomAccessFile file = new SmbRandomAccessFile(peer.file(), "r")) {
            byte[] buffer = new byte[2 * MIB + 7];
            assertEquals(buffer.length, file.read(buffer));
            assertContent(buffer, buffer.length, 0);
            assertEquals(buffer.length, file.getFilePointer());
        }
    }

    private static byte[] data(int length) {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++) {
            data[i] = content(i);
        }
        return data;
    }

    private static void assertSplitWrite(Peer peer, byte[] data, int credits) {
        assertArrayEquals(data, Arrays.copyOf(peer.written, data.length));
        int left = data.length;
        for (int[] write : peer.writes) {
            assertTrue(write[0] <= credits * CREDIT, "WRITE larger than the window: " + write[0]);
            left -= write[0];
            assertEquals(left, write[1], "RemainingBytes");
        }
        assertEquals(0, left);
        assertEquals(credits, peer.permits.availablePermits());
    }

    @Test
    void streamWriteIsSplitToFitTheCreditWindow() throws Exception {
        for (int credits : new int[] { 1, 4 }) {
            try (Peer peer = new Peer(credits); SmbFileOutputStream stream = new SmbFileOutputStream(peer.file())) {
                when(peer.config.getResponseTimeout()).thenReturn(30);
                byte[] data = data(2 * MIB + 7);
                stream.write(data);
                assertSplitWrite(peer, data, credits);
            }
        }
    }

    @Test
    void randomAccessWriteIsSplitToFitTheCreditWindow() throws Exception {
        try (Peer peer = new Peer(4); SmbRandomAccessFile file = new SmbRandomAccessFile(peer.file(), "rw")) {
            when(peer.config.getResponseTimeout()).thenReturn(30);
            byte[] data = data(2 * MIB + 7);
            file.write(data);
            assertSplitWrite(peer, data, 4);
            assertEquals(data.length, file.getFilePointer());
        }
    }

    @Test
    void pipeWritesAreNotSplit() throws Exception {
        try (Peer peer = new Peer(1)) {
            SmbFile pipe = peer.file();
            when(pipe.getType()).thenReturn(SmbConstants.TYPE_NAMED_PIPE);
            when(peer.config.getResponseTimeout()).thenReturn(10);
            try (SmbFileOutputStream stream = new SmbFileOutputStream(pipe)) {
                assertThrows(IOException.class, () -> stream.write(new byte[2 * CREDIT]));
            }
            assertTrue(peer.writes.isEmpty());
        }
    }

    @Test
    void specialWritesKeepTheirOriginalCreditRequirement() throws Exception {
        try (Peer peer = new Peer(1)) {
            when(peer.config.getResponseTimeout()).thenReturn(10);
            for (int mode = 0; mode < 2; mode++) {
                Smb2WriteRequest request = peer.writeRequest(MIB);
                if (mode == 0) {
                    request.setAllowCreditAdjustment(false);
                } else {
                    request.setWriteFlags(2); // SMB2_WRITEFLAG_WRITE_UNBUFFERED
                }
                assertThrows(SmbException.class, () -> peer.write(request));
                assertEquals(16, request.getCreditCost());
                assertEquals(1, peer.permits.availablePermits());
                assertTrue(peer.writes.isEmpty());
            }
        }
    }
}
