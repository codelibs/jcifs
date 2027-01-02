package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;

import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWrite;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWriteResponse;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2FlushRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteResponse;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class SmbFileOutputStreamTest {

    @Mock
    private SmbFile mockFile;

    @Mock
    private SmbTreeHandleImpl mockTreeHandle;

    @Mock
    private SmbFileHandleImpl mockFileHandle;

    @Mock
    private Configuration mockConfig;

    @Mock
    private Smb2WriteResponse mockWriteResponse;

    private SmbFileOutputStream outputStream;

    @BeforeEach
    void setUp() {
        // Common setup for most tests
        lenient().when(mockFileHandle.getTree()).thenReturn(mockTreeHandle);
        lenient().when(mockTreeHandle.getConfig()).thenReturn(mockConfig);
    }

    @Test
    void testWriteSingleByte() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(false, true); // First false to trigger ensureOpen, then true
        when(mockFileHandle.getFileId()).thenReturn(new byte[16]);
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);

        // Mock for ensureOpen to reopen file
        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(mockFileHandle);

        when(mockTreeHandle.send(any(Smb2WriteRequest.class), any())).thenReturn(mockWriteResponse);
        when(mockWriteResponse.getCount()).thenReturn(1);

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        // When
        outputStream.write(65); // Write 'A'

        // Then
        verify(mockTreeHandle, atLeastOnce()).send(any(Smb2WriteRequest.class), any());
    }

    @Test
    void testWriteByteArray() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(false, true);
        when(mockFileHandle.getFileId()).thenReturn(new byte[16]);
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);

        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(mockFileHandle);

        byte[] data = "Hello World".getBytes();
        when(mockTreeHandle.send(any(Smb2WriteRequest.class), any())).thenReturn(mockWriteResponse);
        when(mockWriteResponse.getCount()).thenReturn(data.length);

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        // When
        outputStream.write(data);

        // Then
        verify(mockTreeHandle, atLeastOnce()).send(any(Smb2WriteRequest.class), any());
    }

    @Test
    void testFlushSendsFlushRequest() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(false, true);
        when(mockFileHandle.getFileId()).thenReturn(new byte[16]);
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);
        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(mockFileHandle);

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        // When: a write already went straight to the wire, so there is no local buffer for flush() to push. What it
        // owes the caller is the durability barrier - without FLUSH the data may still sit in the server's cache.
        outputStream.flush();

        // Then
        verify(mockTreeHandle).send(any(Smb2FlushRequest.class), any());
    }

    @Test
    void testWriteByteArrayWithOffset() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(false, true);
        when(mockFileHandle.getFileId()).thenReturn(new byte[16]);
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);

        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(mockFileHandle);

        when(mockTreeHandle.send(any(Smb2WriteRequest.class), any())).thenReturn(mockWriteResponse);
        when(mockWriteResponse.getCount()).thenReturn(5);

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        byte[] data = "Hello World".getBytes();

        // When
        outputStream.write(data, 6, 5); // Write "World"

        // Then
        verify(mockTreeHandle, atLeastOnce()).send(any(Smb2WriteRequest.class), any());
    }

    @Test
    void testFlush() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(true);
        // ensureOpen() hands back handle.acquire() for a handle that is already open, so flush() needs this stubbed
        // as the write tests do. SmbFileHandleImpl.acquire() always returns itself, so it is never null in practice.
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);
        when(mockFileHandle.getFileId()).thenReturn(new byte[16]);

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        // When
        outputStream.flush();

        // Then - flush should complete without error
        assertTrue(outputStream.isOpen());
    }

    @Test
    void testClose() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(true).thenReturn(false);

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        // When
        outputStream.close();

        // Then
        verify(mockFileHandle).close();
        verify(mockFile).clearAttributeCache();
        assertFalse(outputStream.isOpen());
    }

    @Test
    void testIsOpen() throws CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(true);

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        // When & Then
        assertTrue(outputStream.isOpen());

        when(mockFileHandle.isValid()).thenReturn(false);
        assertFalse(outputStream.isOpen());
    }

    @Test
    void testWriteAfterClose() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(true);

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        // Close the stream
        outputStream.close();

        // When & Then - after close, tmp is null so write(int) will throw NullPointerException
        // This is the actual behavior of the implementation
        assertThrows(NullPointerException.class, () -> outputStream.write(65));
    }

    @Test
    void testWriteNullArray() throws CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(true);

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        // When & Then
        assertThrows(NullPointerException.class, () -> outputStream.write(null));
        assertThrows(NullPointerException.class, () -> outputStream.write(null, 0, 10));
    }

    @Test
    void testWriteInvalidOffsetAndLength() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(false, true);
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);
        when(mockFileHandle.getFileId()).thenReturn(new byte[16]);

        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(mockFileHandle);

        // Mock responses for successful writes to test boundary conditions
        when(mockTreeHandle.send(any(Smb2WriteRequest.class), any())).thenReturn(mockWriteResponse);
        when(mockWriteResponse.getCount()).thenReturn(10, 5); // Return proper byte counts

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        byte[] data = new byte[10];

        // When & Then - test boundary conditions
        // Negative length or offset should not cause issues (len <= 0 returns early)
        assertDoesNotThrow(() -> outputStream.write(data, 0, -1)); // negative length, returns early
        assertDoesNotThrow(() -> outputStream.write(data, 0, 0)); // zero length, returns early

        // These should pass through to the underlying implementation
        assertDoesNotThrow(() -> outputStream.write(data, 0, 10)); // valid - will consume first mock (10)
        assertDoesNotThrow(() -> outputStream.write(data, 5, 5)); // valid - will consume second mock (5)
    }

    @Test
    void testAppendMode() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(false, true);
        when(mockFileHandle.getFileId()).thenReturn(new byte[16]);
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);

        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(mockFileHandle);
        lenient().when(mockFileHandle.getInitialSize()).thenReturn(100L); // File already has 100 bytes

        when(mockTreeHandle.send(any(Smb2WriteRequest.class), any())).thenReturn(mockWriteResponse);
        when(mockWriteResponse.getCount()).thenReturn(8);

        // Create output stream in append mode - note the append flag sets initial fp to 100
        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_APPEND, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        byte[] data = "Appended".getBytes();

        // When
        outputStream.write(data);

        // Then - verify write request was sent
        verify(mockTreeHandle, atLeastOnce()).send(any(Smb2WriteRequest.class), any());
    }

    @Test
    void testMultipleWrites() throws IOException, CIFSException {
        // Given
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(false, true, true);
        when(mockFileHandle.getFileId()).thenReturn(new byte[16]);
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);

        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(mockFileHandle);

        when(mockTreeHandle.send(any(Smb2WriteRequest.class), any())).thenReturn(mockWriteResponse);
        when(mockWriteResponse.getCount()).thenReturn(6, 5); // First write returns 6, second returns 5

        outputStream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle,
                SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, SmbConstants.FILE_WRITE_DATA,
                SmbConstants.DEFAULT_SHARING);

        byte[] data1 = "Hello ".getBytes();
        byte[] data2 = "World".getBytes();

        // When
        outputStream.write(data1);
        outputStream.write(data2);

        // Then - verify two write requests were sent
        verify(mockTreeHandle, times(2)).send(any(Smb2WriteRequest.class), any());
    }

    @Test
    void testConstructorWithSmbFileOnly() throws IOException, CIFSException {
        // Given
        // Mock the AutoCloseable tree handle behavior
        SmbTreeHandleImpl autoCloseableMockTreeHandle = mock(SmbTreeHandleImpl.class);
        when(mockFile.ensureTreeConnected()).thenReturn(autoCloseableMockTreeHandle);
        when(autoCloseableMockTreeHandle.isSMB2()).thenReturn(true);
        lenient().when(autoCloseableMockTreeHandle.getConfig()).thenReturn(mockConfig);

        // Mock the AutoCloseable file handle behavior
        SmbFileHandleImpl autoCloseableMockFileHandle = mock(SmbFileHandleImpl.class);
        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(autoCloseableMockFileHandle);
        when(autoCloseableMockFileHandle.acquire()).thenReturn(autoCloseableMockFileHandle);
        lenient().when(autoCloseableMockFileHandle.isValid()).thenReturn(true);
        lenient().when(autoCloseableMockFileHandle.getInitialSize()).thenReturn(0L);

        when(autoCloseableMockTreeHandle.getSendBufferSize()).thenReturn(65536);

        // When
        outputStream = new SmbFileOutputStream(mockFile);

        // Then
        assertNotNull(outputStream);

        // Verify the AutoCloseable resources were closed
        verify(autoCloseableMockTreeHandle).close();
        verify(autoCloseableMockFileHandle).close();
    }

    @Test
    void testConstructorWithAppendFlag() throws IOException, CIFSException {
        // Given
        // Mock the AutoCloseable tree handle behavior
        SmbTreeHandleImpl autoCloseableMockTreeHandle = mock(SmbTreeHandleImpl.class);
        when(mockFile.ensureTreeConnected()).thenReturn(autoCloseableMockTreeHandle);
        when(autoCloseableMockTreeHandle.isSMB2()).thenReturn(true);
        lenient().when(autoCloseableMockTreeHandle.getConfig()).thenReturn(mockConfig);

        // Mock the AutoCloseable file handle behavior
        SmbFileHandleImpl autoCloseableMockFileHandle = mock(SmbFileHandleImpl.class);
        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(autoCloseableMockFileHandle);
        when(autoCloseableMockFileHandle.acquire()).thenReturn(autoCloseableMockFileHandle);
        lenient().when(autoCloseableMockFileHandle.isValid()).thenReturn(true);
        when(autoCloseableMockFileHandle.getInitialSize()).thenReturn(50L); // Existing file with 50 bytes

        when(autoCloseableMockTreeHandle.getSendBufferSize()).thenReturn(65536);

        // When
        outputStream = new SmbFileOutputStream(mockFile, true);

        // Then
        assertNotNull(outputStream);

        // Verify the AutoCloseable resources were closed
        verify(autoCloseableMockTreeHandle).close();
        verify(autoCloseableMockFileHandle).close();
    }

    @Test
    void splitWriteReportsBytesLeftAfterEachChunk() throws IOException {
        when(mockTreeHandle.isSMB2()).thenReturn(true);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFileHandle.isValid()).thenReturn(true);
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);
        when(mockFileHandle.getFileId()).thenReturn(new byte[16]);
        when(mockTreeHandle.send(any(Smb2WriteRequest.class), any())).thenReturn(mockWriteResponse);
        when(mockWriteResponse.getCount()).thenReturn(65536, 17);

        try (SmbFileOutputStream stream = new SmbFileOutputStream(mockFile, mockTreeHandle, mockFileHandle, SmbConstants.O_WRONLY,
                SmbConstants.FILE_WRITE_DATA, SmbConstants.DEFAULT_SHARING)) {
            stream.write(new byte[65536 + 17]);
        }

        final ArgumentCaptor<Smb2WriteRequest> writes = ArgumentCaptor.forClass(Smb2WriteRequest.class);
        verify(mockTreeHandle, times(2)).send(writes.capture(), any());
        final byte[] wire = new byte[writes.getAllValues().get(0).size()];
        writes.getAllValues().get(0).encode(wire, 0);
        assertEquals(17, SMBUtil.readInt4(wire, 64 + 36));
        writes.getAllValues().get(1).encode(wire, 0);
        assertEquals(0, SMBUtil.readInt4(wire, 64 + 36));
    }

    @Test
    void testWriteAtTheLast32BitOffsetWithoutNtSmbs() throws IOException, CIFSException {
        appendWithoutNtSmbs(0xFFFF_FFFFL);

        // no server answers, so the reply counts no bytes: what matters is that the request goes out
        assertThrows(IOException.class, () -> outputStream.write(new byte[8]));

        verify(mockTreeHandle).send(any(SmbComWrite.class), any(SmbComWriteResponse.class), eq(RequestParam.NO_RETRY));
    }

    @Test
    void testWriteBeyond32BitsWithoutNtSmbsIsRefused() throws IOException, CIFSException {
        appendWithoutNtSmbs(1L << 32);

        assertThrows(IOException.class, () -> outputStream.write(new byte[8]));

        verify(mockTreeHandle, never()).send(any(SmbComWrite.class), any(SmbComWriteResponse.class), eq(RequestParam.NO_RETRY));
    }

    /** An appending stream to a server without NT SMBs, on a file of the given length. */
    private void appendWithoutNtSmbs(final long length) throws CIFSException {
        when(mockTreeHandle.isSMB2()).thenReturn(false);
        when(mockTreeHandle.getSendBufferSize()).thenReturn(65536);
        when(mockFile.ensureTreeConnected()).thenReturn(mockTreeHandle);
        when(mockFile.openUnshared(anyInt(), anyInt(), anyInt(), anyInt(), anyInt())).thenReturn(mockFileHandle);
        when(mockFileHandle.acquire()).thenReturn(mockFileHandle);
        lenient().when(mockFileHandle.isValid()).thenReturn(true);
        when(mockFileHandle.getInitialSize()).thenReturn(length);
        outputStream = new SmbFileOutputStream(mockFile, true);
    }
}
