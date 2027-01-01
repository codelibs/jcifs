package org.codelibs.jcifs.smb.impl;

import java.io.ByteArrayOutputStream;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.concurrent.atomic.AtomicInteger;

import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWrite;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWriteResponse;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2SetFileInformation;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2SetFileInformationResponse;
import org.codelibs.jcifs.smb.internal.smb2.info.Smb2SetInfoRequest;
import org.codelibs.jcifs.smb.internal.smb2.lock.Smb2Lock;
import org.codelibs.jcifs.smb.internal.smb2.lock.Smb2LockRequest;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * Tests for SmbRandomAccessFile covering happy paths, edge cases, and interactions.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
public class SmbRandomAccessFileTest {

    // Helper: build a minimally wired instance with mocks; avoids real I/O
    private SmbRandomAccessFile newInstance(String mode, boolean smb2, boolean ntSmbsCap, boolean unshared) throws CIFSException {
        SmbFile file = mock(SmbFile.class);
        SmbTreeHandleImpl tree = mock(SmbTreeHandleImpl.class);
        Configuration cfg = mock(Configuration.class);
        SmbFileHandleImpl fh = mock(SmbFileHandleImpl.class);

        when(file.ensureTreeConnected()).thenReturn(tree);
        when(tree.getConfig()).thenReturn(cfg);
        when(tree.getReceiveBufferSize()).thenReturn(1024);
        when(tree.getSendBufferSize()).thenReturn(1024);
        when(tree.hasCapability(anyInt())).thenAnswer(inv -> ntSmbsCap && inv.getArgument(0).equals(SmbConstants.CAP_NT_SMBS));
        when(tree.areSignaturesActive()).thenReturn(false);
        when(tree.isSMB2()).thenReturn(smb2);

        when(file.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(fh);
        when(fh.acquire()).thenReturn(fh);
        when(fh.isValid()).thenReturn(true);
        when(fh.getTree()).thenReturn(tree);
        when(fh.getFileId()).thenReturn(new byte[16]);
        when(fh.getFid()).thenReturn(1);

        // build via package-private constructor to control unshared flag
        return new SmbRandomAccessFile(file, mode, SmbConstants.DEFAULT_SHARING, unshared);
    }

    // Helper: like newInstance, but the caller keeps the tree mock so it can pin what went onto the wire
    private SmbRandomAccessFile newWithTree(SmbTreeHandleImpl tree, boolean smb2) throws CIFSException {
        SmbFile file = mock(SmbFile.class);
        Configuration cfg = mock(Configuration.class);
        SmbFileHandleImpl fh = mock(SmbFileHandleImpl.class);

        when(file.ensureTreeConnected()).thenReturn(tree);
        when(tree.getConfig()).thenReturn(cfg);
        when(tree.getReceiveBufferSize()).thenReturn(1024);
        when(tree.getSendBufferSize()).thenReturn(1024);
        when(tree.areSignaturesActive()).thenReturn(false);
        when(tree.isSMB2()).thenReturn(smb2);

        when(file.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(fh);
        when(fh.acquire()).thenReturn(fh);
        when(fh.isValid()).thenReturn(true);
        when(fh.getTree()).thenReturn(tree);
        when(fh.getFileId()).thenReturn(new byte[16]);
        when(fh.getFid()).thenReturn(1);

        return new SmbRandomAccessFile(file, "rw", SmbConstants.DEFAULT_SHARING, false);
    }

    // Helper: the encoded bytes of the single lock request that was sent. Asserting on the wire rather than on the
    // object is deliberate - a lock element that is built correctly but laid out wrongly is exactly the defect that
    // only shows up once a server has to read it.
    private static byte[] sentLockRequest(SmbTreeHandleImpl tree) throws CIFSException {
        ArgumentCaptor<Smb2LockRequest> captor = ArgumentCaptor.forClass(Smb2LockRequest.class);
        verify(tree).send(captor.capture(), eq(RequestParam.NO_RETRY));
        byte[] buffer = new byte[captor.getValue().size()];
        captor.getValue().encode(buffer, 0);
        return buffer;
    }

    // Header is 64 bytes, then StructureSize/LockCount/LockSequence/FileId take 24, so the lock element starts at 88
    // and carries Offset(8) at 88, Length(8) at 96 and Flags(4) at 104.
    private static final int LOCK_OFFSET = 88;
    private static final int LOCK_LENGTH = 96;
    private static final int LOCK_FLAGS = 104;

    @Test
    @DisplayName("lock(): locks exactly the range given, exclusively")
    void lock_sendsExclusiveLockForTheRange() throws Exception {
        SmbTreeHandleImpl tree = mock(SmbTreeHandleImpl.class);
        SmbRandomAccessFile raf = newWithTree(tree, true);

        raf.lock(64, 16, false);

        byte[] sent = sentLockRequest(tree);
        assertEquals(64L, SMBUtil.readInt8(sent, LOCK_OFFSET), "the lock should start where it was asked to");
        assertEquals(16L, SMBUtil.readInt8(sent, LOCK_LENGTH), "the lock should cover the length it was asked to");
        assertEquals(Smb2Lock.SMB2_LOCKFLAG_EXCLUSIVE_LOCK, SMBUtil.readInt4(sent, LOCK_FLAGS),
                "a lock that is not shared goes out as an exclusive one, and must not ask to fail immediately");
    }

    @Test
    @DisplayName("lock(shared): asks for a shared lock instead")
    void lock_shared_sendsSharedLock() throws Exception {
        SmbTreeHandleImpl tree = mock(SmbTreeHandleImpl.class);
        SmbRandomAccessFile raf = newWithTree(tree, true);

        raf.lock(0, 8, true);

        assertEquals(Smb2Lock.SMB2_LOCKFLAG_SHARED_LOCK, SMBUtil.readInt4(sentLockRequest(tree), LOCK_FLAGS),
                "a shared lock must not go out as an exclusive one, or it would lock other readers out");
    }

    @Test
    @DisplayName("tryLock(): asks the server to fail immediately rather than queue the lock")
    void tryLock_asksToFailImmediately() throws Exception {
        SmbTreeHandleImpl tree = mock(SmbTreeHandleImpl.class);
        SmbRandomAccessFile raf = newWithTree(tree, true);

        assertTrue(raf.tryLock(0, 8, false), "a lock the server did not refuse should be reported as taken");

        assertEquals(Smb2Lock.SMB2_LOCKFLAG_EXCLUSIVE_LOCK | Smb2Lock.SMB2_LOCKFLAG_FAIL_IMMEDIATELY,
                SMBUtil.readInt4(sentLockRequest(tree), LOCK_FLAGS),
                "without FAIL_IMMEDIATELY the server queues the request, and tryLock would block instead of returning");
    }

    @Test
    @DisplayName("tryLock(): returns false, rather than throwing, when another open holds the range")
    void tryLock_returnsFalseWhenTheRangeIsHeld() throws Exception {
        SmbTreeHandleImpl tree = mock(SmbTreeHandleImpl.class);
        SmbRandomAccessFile raf = newWithTree(tree, true);
        // 0xC0000055 is STATUS_LOCK_NOT_GRANTED, what a server answers a FAIL_IMMEDIATELY lock it will not grant
        doThrow(new SmbException(0xC0000055, false)).when(tree).send(any(Smb2LockRequest.class), eq(RequestParam.NO_RETRY));

        assertFalse(raf.tryLock(0, 8, false), "a range another open holds is the answer tryLock exists to give, not an error");
    }

    @Test
    @DisplayName("unlock(): releases the range with the unlock flag")
    void unlock_sendsUnlockFlag() throws Exception {
        SmbTreeHandleImpl tree = mock(SmbTreeHandleImpl.class);
        SmbRandomAccessFile raf = newWithTree(tree, true);

        raf.unlock(32, 8);

        byte[] sent = sentLockRequest(tree);
        assertEquals(32L, SMBUtil.readInt8(sent, LOCK_OFFSET), "the unlock has to name the range that was locked");
        assertEquals(Smb2Lock.SMB2_LOCKFLAG_UNLOCK, SMBUtil.readInt4(sent, LOCK_FLAGS), "an unlock must carry the unlock flag alone");
    }

    @Test
    @DisplayName("locking over SMB1 is refused rather than silently doing nothing")
    void lock_onSmb1_refused() throws Exception {
        SmbTreeHandleImpl tree = mock(SmbTreeHandleImpl.class);
        SmbRandomAccessFile raf = newWithTree(tree, false);

        assertThrows(SmbUnsupportedOperationException.class, () -> raf.lock(0, 8, false),
                "this client has no SMB1 lock request, so the call has to fail rather than appear to have locked something");
        verify(tree, never()).send(any(Smb2LockRequest.class), eq(RequestParam.NO_RETRY));
    }

    @Test
    @DisplayName("Constructor: invalid mode throws IllegalArgumentException")
    void constructor_invalidMode_throws() {
        SmbFile file = mock(SmbFile.class);
        assertThrows(IllegalArgumentException.class, () -> new SmbRandomAccessFile(file, "badmode"));
    }

    @Test
    @DisplayName("Read-only mode does not ask the server to create the file")
    void readOnlyMode_doesNotRequestCreate() throws Exception {
        SmbFile file = mock(SmbFile.class);
        SmbTreeHandleImpl tree = mock(SmbTreeHandleImpl.class);
        Configuration cfg = mock(Configuration.class);
        SmbFileHandleImpl fh = mock(SmbFileHandleImpl.class);

        when(file.ensureTreeConnected()).thenReturn(tree);
        when(tree.getConfig()).thenReturn(cfg);
        when(tree.getReceiveBufferSize()).thenReturn(1024);
        when(tree.getSendBufferSize()).thenReturn(1024);
        when(tree.isSMB2()).thenReturn(true);
        when(file.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(fh);
        when(fh.acquire()).thenReturn(fh);
        when(fh.isValid()).thenReturn(true);

        new SmbRandomAccessFile(file, "r", SmbConstants.DEFAULT_SHARING, false);

        // O_CREAT becomes FILE_OPEN_IF, which opens a missing file by creating an empty one. Asking for that while
        // opening read-only is wrong on the first open, and wrong again on every reopen after a dropped connection,
        // because the flags are replayed as they were.
        ArgumentCaptor<Integer> flags = ArgumentCaptor.forClass(Integer.class);
        verify(file).openUnshared(flags.capture(), anyInt(), anyInt(), anyInt(), anyInt());
        assertEquals(0, flags.getValue() & SmbConstants.O_CREAT,
                "read-only open must not carry O_CREAT, or a missing file comes back as an empty one");
    }

    @Test
    @DisplayName("open(): acquires and releases handle (no I/O)")
    void open_acquiresAndReleasesHandle() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("rw", false, true, false));
        SmbFileHandleImpl fh = mock(SmbFileHandleImpl.class);
        doReturn(fh).when(raf).ensureOpen();

        // Act
        raf.open();

        // Assert: open() ensures handle and closes it via try-with-resources
        verify(raf, times(1)).ensureOpen();
        verify(fh, times(1)).close();
    }

    @Test
    @DisplayName("close(): clears cache and closes handle; does not close shared SmbFile")
    void close_sharedFile_closesHandle_only() throws Exception {
        SmbRandomAccessFile raf = newInstance("rw", false, true, false);
        SmbFile file = (SmbFile) getField(raf, "file");
        SmbFileHandleImpl handle = (SmbFileHandleImpl) getField(raf, "handle");

        // Act
        raf.close();

        // Assert interactions
        verify(handle, atLeastOnce()).close();
        verify(file, times(1)).clearAttributeCache();
        verify(file, never()).close();
    }

    @Test
    @DisplayName("close(): closes SmbFile when unsharedFile=true")
    void close_unsharedFile_closesFile() throws Exception {
        SmbRandomAccessFile raf = newInstance("rw", false, true, true);
        SmbFile file = (SmbFile) getField(raf, "file");

        raf.close();

        verify(file, times(1)).clearAttributeCache();
        verify(file, times(1)).close();
    }

    @Test
    @DisplayName("read(byte[],off,0): returns 0 without I/O")
    void read_lenZero_returnsZero() throws Exception {
        SmbRandomAccessFile raf = newInstance("r", false, false, false);
        byte[] buf = new byte[4];
        assertEquals(0, raf.read(buf, 0, 0));
    }

    @Test
    @DisplayName("read(): returns -1 when underlying read reports EOF")
    void read_returnsMinusOne_onEOF() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("r", false, false, false));
        // Stub the 3-arg read to signal EOF
        doReturn(-1).when(raf).read(any(byte[].class), anyInt(), eq(1));
        assertEquals(-1, raf.read());
    }

    @Test
    @DisplayName("readFully(): throws SmbEndOfFileException on premature EOF")
    void readFully_throws_onEOF() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("r", false, false, false));
        doReturn(-1).when(raf).read(any(byte[].class), anyInt(), anyInt());
        assertThrows(SmbEndOfFileException.class, () -> raf.readFully(new byte[4]));
    }

    @Test
    @DisplayName("readFully(): reads across multiple partial reads")
    void readFully_readsAll() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("r", false, false, false));
        AtomicInteger calls = new AtomicInteger();
        doAnswer(inv -> {
            int len = inv.getArgument(2);
            // First call returns len-1, second returns 1
            return calls.getAndIncrement() == 0 ? Math.max(1, len - 1) : 1;
        }).when(raf).read(any(byte[].class), anyInt(), anyInt());
        byte[] dst = new byte[4];
        assertDoesNotThrow(() -> raf.readFully(dst));
        assertEquals(2, calls.get());
    }

    @Test
    @DisplayName("skipBytes(): advances file pointer for positive values")
    void skipBytes_advancesFP() throws Exception {
        SmbRandomAccessFile raf = newInstance("r", false, false, false);
        assertEquals(0L, raf.getFilePointer());
        int skipped = raf.skipBytes(5);
        assertEquals(5, skipped);
        assertEquals(5L, raf.getFilePointer());
        assertEquals(0, raf.skipBytes(-3));
    }

    @Test
    @DisplayName("seek() and getFilePointer(): set and get position")
    void seek_and_getFilePointer() throws Exception {
        SmbRandomAccessFile raf = newInstance("r", false, false, false);
        raf.seek(123L);
        assertEquals(123L, raf.getFilePointer());
    }

    @Test
    @DisplayName("length(): delegates to SmbFile.length()")
    void length_delegates() throws Exception {
        SmbRandomAccessFile raf = newInstance("r", false, false, false);
        SmbFile file = (SmbFile) getField(raf, "file");
        when(file.length()).thenReturn(42L);
        assertEquals(42L, raf.length());
    }

    @Test
    @DisplayName("setLength(): SMB2 path sends Smb2SetInfoRequest")
    void setLength_smb2_sendsSetInfo() throws Exception {
        SmbRandomAccessFile raf = newInstance("rw", true, false, false);
        SmbFileHandleImpl fh = (SmbFileHandleImpl) getField(raf, "handle");
        SmbTreeHandleImpl tree = fh.getTree();
        // do not actually perform network call
        when(tree.send(any(org.codelibs.jcifs.smb.internal.Request.class), any(RequestParam.class))).thenReturn(null);

        raf.setLength(100L);

        verify(tree, times(1)).send(any(Smb2SetInfoRequest.class), eq(RequestParam.NO_RETRY));
    }

    @Test
    @DisplayName("setLength(): NT SMBs capability uses Trans2SetFileInformation")
    void setLength_ntsmbs_usesTrans2() throws Exception {
        SmbRandomAccessFile raf = newInstance("rw", false, true, false);
        SmbFileHandleImpl fh = (SmbFileHandleImpl) getField(raf, "handle");
        SmbTreeHandleImpl tree = fh.getTree();
        when(tree.send(any(Trans2SetFileInformation.class), any(Trans2SetFileInformationResponse.class), any(RequestParam.class)))
                .thenReturn(null);

        raf.setLength(200L);

        verify(tree, times(1)).send(any(Trans2SetFileInformation.class), any(Trans2SetFileInformationResponse.class),
                eq(RequestParam.NO_RETRY));
    }

    @Test
    @DisplayName("setLength(): legacy path uses SmbComWrite for truncation")
    void setLength_legacy_usesComWrite() throws Exception {
        SmbRandomAccessFile raf = newInstance("rw", false, false, false);
        SmbFileHandleImpl fh = (SmbFileHandleImpl) getField(raf, "handle");
        SmbTreeHandleImpl tree = fh.getTree();
        when(tree.send(any(SmbComWrite.class), any(SmbComWriteResponse.class), any(RequestParam.class))).thenReturn(null);

        raf.setLength(0L);

        verify(tree, times(1)).send(any(SmbComWrite.class), any(SmbComWriteResponse.class), eq(RequestParam.NO_RETRY));
    }

    @Test
    @DisplayName("setLength(): a length of more than 32 bits is refused where only SmbComWrite is there to send it")
    void setLength_legacy_refusesMoreThan32Bits() throws Exception {
        SmbRandomAccessFile raf = newInstance("rw", false, false, false);
        SmbFileHandleImpl fh = (SmbFileHandleImpl) getField(raf, "handle");
        SmbTreeHandleImpl tree = fh.getTree();

        assertThrows(SmbException.class, () -> raf.setLength(1L << 32));

        verify(tree, never()).send(any(SmbComWrite.class), any(SmbComWriteResponse.class), any(RequestParam.class));
    }

    @Test
    @DisplayName("readBoolean/readByte/readUnsignedByte: decode 1-byte values")
    void read_oneByteVariants() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("r", false, false, false));
        // For each 1-byte read, fill provided buffer with 0xFF/0x01
        doAnswer(inv -> {
            byte[] b = inv.getArgument(0);
            int off = inv.getArgument(1);
            b[off] = (byte) 0xFF;
            return 1;
        }).when(raf).read(any(byte[].class), anyInt(), eq(1));
        assertTrue(raf.readBoolean());
        assertEquals((byte) 0xFF, raf.readByte());
        assertEquals(0xFF, raf.readUnsignedByte());
    }

    @Test
    @DisplayName("readShort/UnsignedShort/Char: big-endian decoding")
    void read_twoByteVariants() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("r", false, false, false));
        doAnswer(inv -> {
            byte[] b = inv.getArgument(0);
            int off = inv.getArgument(1);
            b[off] = 0x12;
            b[off + 1] = 0x34;
            return 2;
        }).when(raf).read(any(byte[].class), anyInt(), eq(2));
        assertEquals(0x1234, raf.readUnsignedShort());
        assertEquals((short) 0x1234, raf.readShort());
        assertEquals((char) 0x1234, raf.readChar());
    }

    @Test
    @DisplayName("readInt/Long/Float/Double: big-endian decoding")
    void read_multiByteVariants() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("r", false, false, false));
        // int 0x01020304
        doAnswer(inv -> {
            byte[] b = inv.getArgument(0);
            int off = inv.getArgument(1);
            b[off] = 0x01;
            b[off + 1] = 0x02;
            b[off + 2] = 0x03;
            b[off + 3] = 0x04;
            return 4;
        }).when(raf).read(any(byte[].class), anyInt(), eq(4));
        assertEquals(0x01020304, raf.readInt());

        // long 0x0102030405060708L
        doAnswer(inv -> {
            byte[] b = inv.getArgument(0);
            int off = inv.getArgument(1);
            b[off] = 0x01;
            b[off + 1] = 0x02;
            b[off + 2] = 0x03;
            b[off + 3] = 0x04;
            b[off + 4] = 0x05;
            b[off + 5] = 0x06;
            b[off + 6] = 0x07;
            b[off + 7] = 0x08;
            return 8;
        }).when(raf).read(any(byte[].class), anyInt(), eq(8));
        assertEquals(0x0102030405060708L, raf.readLong());

        // float 1.0f -> 0x3F800000
        doAnswer(inv -> {
            byte[] b = inv.getArgument(0);
            int off = inv.getArgument(1);
            b[off] = 0x3F;
            b[off + 1] = (byte) 0x80;
            b[off + 2] = 0x00;
            b[off + 3] = 0x00;
            return 4;
        }).when(raf).read(any(byte[].class), anyInt(), eq(4));
        assertEquals(1.0f, raf.readFloat(), 0.00001);

        // double 1.0 -> 0x3FF0000000000000
        doAnswer(inv -> {
            byte[] b = inv.getArgument(0);
            int off = inv.getArgument(1);
            b[off] = 0x3F;
            b[off + 1] = (byte) 0xF0;
            b[off + 2] = 0x00;
            b[off + 3] = 0x00;
            b[off + 4] = 0x00;
            b[off + 5] = 0x00;
            b[off + 6] = 0x00;
            b[off + 7] = 0x00;
            return 8;
        }).when(raf).read(any(byte[].class), anyInt(), eq(8));
        assertEquals(1.0d, raf.readDouble(), 0.0000001);
    }

    @Test
    @DisplayName("readLine(): reads until newline and handles CRLF")
    void readLine_reads() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("r", false, false, false));
        // Sequence: 'a','b','\r','\n','c','\n'
        when(raf.read()).thenReturn((int) 'a', (int) 'b', (int) '\r', (int) '\n');
        assertEquals("ab", raf.readLine());

        when(raf.read()).thenReturn((int) 'c', (int) '\n');
        assertEquals("c", raf.readLine());

        when(raf.read()).thenReturn(-1);
        assertNull(raf.readLine());
    }

    @Test
    @DisplayName("readUTF(): decodes bytes after size prefix")
    void readUTF_decodes() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("r", false, false, false));
        // Size prefix 3, then bytes for "abc"
        doReturn(3).when(raf).readUnsignedShort();
        doAnswer(inv -> {
            byte[] b = inv.getArgument(0);
            int off = inv.getArgument(1);
            b[off] = 'a';
            b[off + 1] = 'b';
            b[off + 2] = 'c';
            return 3;
        }).when(raf).read(any(byte[].class), anyInt(), eq(3));
        assertEquals("abc", raf.readUTF());
    }

    // Serves content through read(byte[], int, int), at most chunk bytes a call, as a server answering short does
    private SmbRandomAccessFile serving(byte[] content, int chunk) throws CIFSException {
        SmbRandomAccessFile raf = spy(newInstance("r", false, false, false));
        AtomicInteger position = new AtomicInteger();
        doAnswer(inv -> {
            byte[] b = inv.getArgument(0);
            int off = inv.getArgument(1);
            int len = inv.getArgument(2);
            int n = Math.min(Math.min(len, chunk), content.length - position.get());
            if (n == 0 && len > 0) {
                return -1;
            }
            System.arraycopy(content, position.getAndAdd(n), b, off, n);
            return n;
        }).when(raf).read(any(byte[].class), anyInt(), anyInt());
        return raf;
    }

    @Test
    @DisplayName("typed readers: collect a value that arrives in several short reads")
    void typedReaders_collectShortReads() throws Exception {
        byte[] content = { 1, 2, 3, 4, 5, 6, 7, 8 };

        assertEquals((short) 0x0102, serving(content, 1).readShort());
        assertEquals(0x0102, serving(content, 1).readUnsignedShort());
        assertEquals((char) 0x0102, serving(content, 1).readChar());
        assertEquals(0x01020304, serving(content, 1).readInt());
        assertEquals(0x0102030405060708L, serving(content, 1).readLong());
        assertEquals(Float.intBitsToFloat(0x01020304), serving(content, 1).readFloat());
        assertEquals(Double.longBitsToDouble(0x0102030405060708L), serving(content, 1).readDouble());
        assertEquals("abc", serving(new byte[] { 0, 3, 'a', 'b', 'c' }, 1).readUTF());
    }

    @Test
    @DisplayName("typed readers: throw when the file ends inside the value")
    void typedReaders_throwWhenTheFileEndsInsideTheValue() throws Exception {
        byte[] content = { 1 };

        assertThrows(SmbEndOfFileException.class, serving(content, 8)::readShort);
        assertThrows(SmbEndOfFileException.class, serving(content, 8)::readUnsignedShort);
        assertThrows(SmbEndOfFileException.class, serving(content, 8)::readChar);
        assertThrows(SmbEndOfFileException.class, serving(content, 8)::readInt);
        assertThrows(SmbEndOfFileException.class, serving(content, 8)::readLong);
        assertThrows(SmbEndOfFileException.class, serving(content, 8)::readFloat);
        assertThrows(SmbEndOfFileException.class, serving(content, 8)::readDouble);
        assertThrows(SmbEndOfFileException.class, serving(new byte[] { 0, 10, 'a', 'b', 'c' }, 8)::readUTF);
    }

    @Test
    @DisplayName("write(boolean/byte): writes single byte")
    void write_oneByteVariants() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("rw", false, true, false));
        // Intercept the 3-arg write to validate len
        doNothing().when(raf).write(any(byte[].class), anyInt(), anyInt());
        raf.writeBoolean(true);
        raf.writeByte(0x7F);
        ArgumentCaptor<Integer> lenCap = ArgumentCaptor.forClass(Integer.class);
        verify(raf, atLeast(2)).write(any(byte[].class), anyInt(), lenCap.capture());
        assertTrue(lenCap.getAllValues().stream().allMatch(len -> len == 1));
    }

    @Test
    @DisplayName("write(short/char/int/long/float/double): correct byte lengths")
    void write_multiByteVariants_lengths() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("rw", false, true, false));
        doNothing().when(raf).write(any(byte[].class), anyInt(), anyInt());

        raf.writeShort(1);
        raf.writeChar('A');
        raf.writeInt(1);
        raf.writeLong(1L);
        raf.writeFloat(1.0f);
        raf.writeDouble(1.0);

        // Verify length counts - using times() to check exact counts
        verify(raf, times(2)).write(any(byte[].class), anyInt(), eq(2)); // short and char
        verify(raf, times(2)).write(any(byte[].class), anyInt(), eq(4)); // int and float
        verify(raf, times(2)).write(any(byte[].class), anyInt(), eq(8)); // long and double
    }

    @Test
    @DisplayName("writeBytes(): writes string bytes; writeChars(): 2x length")
    void write_stringVariants() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("rw", false, true, false));
        doNothing().when(raf).write(any(byte[].class), anyInt(), anyInt());

        raf.writeBytes("hi");
        raf.writeChars("yo");

        verify(raf).write(any(byte[].class), eq(0), eq(2)); // bytes
        verify(raf).write(any(byte[].class), eq(0), eq(4)); // chars
    }

    @Test
    @DisplayName("writeUTF(): prefixes size and writes encoded bytes")
    void writeUTF_encodesAndPrefixes() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("rw", false, true, false));
        doNothing().when(raf).write(any(byte[].class), anyInt(), anyInt());
        doNothing().when(raf).writeShort(anyInt());

        raf.writeUTF("é"); // 2-byte UTF-8 char

        // size prefix should be 2, and then write called with len=2
        verify(raf).writeShort(eq(2));
        verify(raf).write(any(byte[].class), eq(0), eq(2));
    }

    @Test
    @DisplayName("write(byte[],off,0): returns without I/O")
    void write_lenZero_noIO() throws Exception {
        SmbRandomAccessFile raf = spy(newInstance("rw", false, true, false));
        // If ensureOpen is called, fail the test
        doThrow(new AssertionError("ensureOpen should not be called")).when(raf).ensureOpen();
        raf.write(new byte[1], 0, 0);
    }

    @Test
    @DisplayName("Null inputs: read(byte[]) and write* with nulls throw NPE")
    void nullInputs_throwNPE() throws Exception {
        SmbRandomAccessFile raf = newInstance("rw", false, true, false);
        assertThrows(NullPointerException.class, () -> raf.read((byte[]) null));
        assertThrows(NullPointerException.class, () -> raf.writeBytes(null));
        assertThrows(NullPointerException.class, () -> raf.writeChars(null));
        assertThrows(NullPointerException.class, () -> raf.writeUTF(null));
    }

    // Small reflection helpers to access private fields for interaction verification
    private static Object getField(Object target, String name) {
        try {
            var f = target.getClass().getDeclaredField(name);
            f.setAccessible(true);
            return f.get(target);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static void setField(Object target, String name, Object value) {
        try {
            var f = target.getClass().getDeclaredField(name);
            f.setAccessible(true);
            f.set(target, value);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    @DisplayName("writeUTF(): an embedded NUL takes two bytes, as DataOutput encodes it")
    void writeUtfCountsAnEmbeddedNulAsTwoBytes() throws Exception {
        final SmbRandomAccessFile raf = spy(newInstance("rw", false, true, false));
        final ByteArrayOutputStream written = new ByteArrayOutputStream();
        doAnswer(invocation -> {
            written.write(invocation.<byte[]> getArgument(0), invocation.getArgument(1), invocation.getArgument(2));
            return null;
        }).when(raf).write(any(byte[].class), anyInt(), anyInt());

        raf.writeUTF("a\u0000b");

        assertArrayEquals(new byte[] { 0, 4, 'a', (byte) 0xC0, (byte) 0x80, 'b' }, written.toByteArray());
    }

    @Test
    @DisplayName("writeUTF(): a string too long for the 16-bit length is refused before anything is written")
    void writeUtfRefusesAStringLongerThanItsLengthField() throws Exception {
        final SmbRandomAccessFile raf = spy(newInstance("rw", false, true, false));
        doNothing().when(raf).write(any(byte[].class), anyInt(), anyInt());

        assertThrows(SmbException.class, () -> raf.writeUTF("a".repeat(65536)));

        verify(raf, never()).write(any(byte[].class), anyInt(), anyInt());
    }
}
