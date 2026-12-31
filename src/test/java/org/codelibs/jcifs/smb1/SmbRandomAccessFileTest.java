package org.codelibs.jcifs.smb1;

import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import org.junit.jupiter.api.DisplayName;
import java.io.ByteArrayOutputStream;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.net.MalformedURLException;
import java.net.UnknownHostException;
import java.util.Arrays;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.mockito.invocation.InvocationOnMock;
import org.mockito.stubbing.Answer;

class SmbRandomAccessFileTest {

    private SmbFile smbFile;
    private SmbTree smbTree;
    private SmbSession smbSession;
    private SmbTransport smbTransport;
    private SmbRandomAccessFile smbRandomAccessFile;

    @BeforeEach
    void setUp() throws MalformedURLException, UnknownHostException, SmbException {
        // Mock the transport layer
        smbTransport = mock(SmbTransport.class);
        smbTransport.rcv_buf_size = 4096;
        smbTransport.snd_buf_size = 4096;

        // Mock the session layer
        smbSession = mock(SmbSession.class);
        smbSession.transport = smbTransport;

        // Mock the tree layer
        smbTree = mock(SmbTree.class);
        smbTree.session = smbSession;
        smbTree.tree_num = 1;

        // Mock the SmbFile
        smbFile = mock(SmbFile.class);
        smbFile.tree = smbTree;
        smbFile.fid = 1;
        smbFile.tree_num = 1;

        when(smbFile.isFile()).thenReturn(true);
        when(smbFile.getUncPath()).thenReturn("\\\\server\\share\\file.txt");
        when(smbFile.isOpen()).thenReturn(true);

        // Mock the open method to do nothing
        doNothing().when(smbFile).open(anyInt(), anyInt(), anyInt(), anyInt());

        smbRandomAccessFile = new SmbRandomAccessFile(smbFile, "rw");
    }

    @Test
    void testConstructor() throws SmbException {
        assertNotNull(smbRandomAccessFile);
        assertEquals(0, smbRandomAccessFile.getFilePointer());
    }

    @Test
    void testGetFilePointer() throws SmbException {
        assertEquals(0, smbRandomAccessFile.getFilePointer());
    }

    @Test
    void testSeek() throws SmbException {
        long newPosition = 100L;
        smbRandomAccessFile.seek(newPosition);
        assertEquals(newPosition, smbRandomAccessFile.getFilePointer());
    }

    @Test
    void testSeekNegativePosition() throws SmbException {
        // seek doesn't throw exception for negative position, it just sets it
        smbRandomAccessFile.seek(-1);
        assertEquals(-1, smbRandomAccessFile.getFilePointer());
    }

    @Test
    void testReadByte() throws SmbException {
        // Mock the read operation to return a specific byte
        doAnswer(new Answer<Void>() {
            @Override
            public Void answer(InvocationOnMock invocation) throws Throwable {
                SmbComReadAndX readCmd = invocation.getArgument(0);
                SmbComReadAndXResponse response = invocation.getArgument(1);
                response.dataLength = 1;
                // The response buffer points to the internal tmp buffer
                if (response.b != null && response.off < response.b.length) {
                    response.b[response.off] = 42; // Return byte value 42
                }
                return null;
            }
        }).when(smbFile).send(any(SmbComReadAndX.class), any(SmbComReadAndXResponse.class));

        int result = smbRandomAccessFile.read();
        assertEquals(42, result);
        assertEquals(1, smbRandomAccessFile.getFilePointer());
    }

    @Test
    void testReadEOF() throws SmbException {
        // Mock the read operation to return EOF
        doAnswer(new Answer<Void>() {
            @Override
            public Void answer(InvocationOnMock invocation) throws Throwable {
                SmbComReadAndXResponse response = invocation.getArgument(1);
                response.dataLength = 0; // EOF
                return null;
            }
        }).when(smbFile).send(any(SmbComReadAndX.class), any(SmbComReadAndXResponse.class));

        int result = smbRandomAccessFile.read();
        assertEquals(-1, result);
    }

    @Test
    void testReadByteArray() throws SmbException {
        byte[] buffer = new byte[10];

        // Mock the read operation
        doAnswer(new Answer<Void>() {
            @Override
            public Void answer(InvocationOnMock invocation) throws Throwable {
                SmbComReadAndXResponse response = invocation.getArgument(1);
                response.dataLength = 10;
                // Copy data to the buffer that was passed in the response constructor
                byte[] testData = new byte[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
                System.arraycopy(testData, 0, response.b, response.off, testData.length);
                return null;
            }
        }).when(smbFile).send(any(SmbComReadAndX.class), any(SmbComReadAndXResponse.class));

        int bytesRead = smbRandomAccessFile.read(buffer);
        assertEquals(10, bytesRead);
        assertArrayEquals(new byte[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 }, buffer);
        assertEquals(10, smbRandomAccessFile.getFilePointer());
    }

    @ParameterizedTest
    @CsvSource({ "1048576, 65465", "4096, 4026" })
    void testReadCountFitsTheProtocolFields(int receiveBufferSize, int expectedCount) throws Exception {
        smbTransport.rcv_buf_size = receiveBufferSize;
        SmbRandomAccessFile file = new SmbRandomAccessFile(smbFile, "r");
        // The mock answers nothing, so the first request comes back as end of file
        file.read(new byte[0x10000]);

        ArgumentCaptor<SmbComReadAndX> request = ArgumentCaptor.forClass(SmbComReadAndX.class);
        verify(smbFile).send(request.capture(), any(SmbComReadAndXResponse.class));
        byte[] parameters = new byte[32];
        request.getValue().writeParameterWordsWireFormat(parameters, 0);
        // MaxCount follows the FID and the 32-bit offset
        assertEquals(expectedCount, ServerMessageBlock.readInt2(parameters, 6));
    }

    @Test
    void testWriteByte() throws SmbException {
        // Mock the write operation
        doAnswer(new Answer<Void>() {
            @Override
            public Void answer(InvocationOnMock invocation) throws Throwable {
                SmbComWriteAndXResponse response = invocation.getArgument(1);
                response.count = 1;
                return null;
            }
        }).when(smbFile).send(any(SmbComWriteAndX.class), any(SmbComWriteAndXResponse.class));

        smbRandomAccessFile.write(42);
        assertEquals(1, smbRandomAccessFile.getFilePointer());
    }

    @Test
    void testWriteByteArray() throws SmbException {
        byte[] testData = new byte[] { 0, 1, 2, 3, 4 };

        // Mock the write operation
        doAnswer(new Answer<Void>() {
            @Override
            public Void answer(InvocationOnMock invocation) throws Throwable {
                SmbComWriteAndXResponse response = invocation.getArgument(1);
                response.count = testData.length;
                return null;
            }
        }).when(smbFile).send(any(SmbComWriteAndX.class), any(SmbComWriteAndXResponse.class));

        smbRandomAccessFile.write(testData);
        assertEquals(testData.length, smbRandomAccessFile.getFilePointer());
    }

    @Test
    void testClose() throws SmbException {
        // Mock isOpen to return false after close
        doAnswer(new Answer<Void>() {
            @Override
            public Void answer(InvocationOnMock invocation) throws Throwable {
                when(smbFile.isOpen()).thenReturn(false);
                return null;
            }
        }).when(smbFile).close(anyLong());

        smbRandomAccessFile.close();

        // After close, file should report as not open
        // Mock the read to throw an exception when file is closed
        doAnswer(new Answer<Void>() {
            @Override
            public Void answer(InvocationOnMock invocation) throws Throwable {
                throw new SmbException("File closed");
            }
        }).when(smbFile).send(any(SmbComReadAndX.class), any(SmbComReadAndXResponse.class));

        assertThrows(Exception.class, () -> {
            smbRandomAccessFile.read();
        });
    }

    @Test
    void testLength() throws SmbException {
        long expectedLength = 1024L;
        when(smbFile.length()).thenReturn(expectedLength);

        assertEquals(expectedLength, smbRandomAccessFile.length());
    }

    @Test
    void testSetLength() throws SmbException {
        long newLength = 2048L;
        smbRandomAccessFile.setLength(newLength);
        // Verify length was set (actual behavior depends on implementation)
    }

    @Test
    void testSkipBytes() throws SmbException {
        int skipAmount = 100;
        int result = smbRandomAccessFile.skipBytes(skipAmount);

        assertEquals(skipAmount, result);
        assertEquals(skipAmount, smbRandomAccessFile.getFilePointer());
    }

    @Test
    void testReadFully() throws SmbException {
        byte[] buffer = new byte[5];

        // Mock the read operation
        doAnswer(new Answer<Void>() {
            @Override
            public Void answer(InvocationOnMock invocation) throws Throwable {
                SmbComReadAndXResponse response = invocation.getArgument(1);
                response.dataLength = 5;
                // Copy data to the buffer that was passed in the response constructor
                byte[] testData = new byte[] { 10, 20, 30, 40, 50 };
                System.arraycopy(testData, 0, response.b, response.off, testData.length);
                return null;
            }
        }).when(smbFile).send(any(SmbComReadAndX.class), any(SmbComReadAndXResponse.class));

        smbRandomAccessFile.readFully(buffer);
        assertArrayEquals(new byte[] { 10, 20, 30, 40, 50 }, buffer);
        assertEquals(5, smbRandomAccessFile.getFilePointer());
    }

    // Answers each request from the offset it names, at most chunk bytes a time, as a server answering short does
    private void serve(byte[] content, int chunk) throws SmbException {
        doAnswer(invocation -> {
            byte[] parameters = new byte[32];
            invocation.<SmbComReadAndX> getArgument(0).writeParameterWordsWireFormat(parameters, 0);
            int offset = ServerMessageBlock.readInt4(parameters, 2);
            int count = ServerMessageBlock.readInt2(parameters, 6);
            SmbComReadAndXResponse response = invocation.getArgument(1);
            response.dataLength = Math.max(0, Math.min(Math.min(chunk, count), content.length - offset));
            System.arraycopy(content, Math.min(offset, content.length), response.b, response.off, response.dataLength);
            return null;
        }).when(smbFile).send(any(SmbComReadAndX.class), any(SmbComReadAndXResponse.class));
    }

    private <T> T fromStart(Reader<T> reader) throws SmbException {
        smbRandomAccessFile.seek(0);
        return reader.read();
    }

    private interface Reader<T> {
        T read() throws SmbException;
    }

    @Test
    void testTypedReadersCollectShortReads() throws SmbException {
        serve(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, 1);

        assertEquals((short) 0x0102, fromStart(smbRandomAccessFile::readShort));
        assertEquals(0x0102, fromStart(smbRandomAccessFile::readUnsignedShort));
        assertEquals((char) 0x0102, fromStart(smbRandomAccessFile::readChar));
        assertEquals(0x01020304, fromStart(smbRandomAccessFile::readInt));
        assertEquals(0x0102030405060708L, fromStart(smbRandomAccessFile::readLong));
        assertEquals(Float.intBitsToFloat(0x01020304), fromStart(smbRandomAccessFile::readFloat));
        assertEquals(Double.longBitsToDouble(0x0102030405060708L), fromStart(smbRandomAccessFile::readDouble));

        serve(new byte[] { 0, 3, 'a', 'b', 'c' }, 1);
        assertEquals("abc", fromStart(smbRandomAccessFile::readUTF));
    }

    @Test
    void testTypedReadersThrowWhenTheFileEndsInsideTheValue() throws SmbException {
        serve(new byte[] { 1 }, 8);

        assertThrows(SmbException.class, () -> fromStart(smbRandomAccessFile::readShort));
        assertThrows(SmbException.class, () -> fromStart(smbRandomAccessFile::readUnsignedShort));
        assertThrows(SmbException.class, () -> fromStart(smbRandomAccessFile::readChar));
        assertThrows(SmbException.class, () -> fromStart(smbRandomAccessFile::readInt));
        assertThrows(SmbException.class, () -> fromStart(smbRandomAccessFile::readLong));
        assertThrows(SmbException.class, () -> fromStart(smbRandomAccessFile::readFloat));
        assertThrows(SmbException.class, () -> fromStart(smbRandomAccessFile::readDouble));

        serve(new byte[] { 0, 10, 'a', 'b', 'c' }, 8);
        assertThrows(SmbException.class, () -> fromStart(smbRandomAccessFile::readUTF));
    }

    @Test
    void testReadFullyContinuesWhereAShortReadStopped() throws SmbException {
        byte[] content = new byte[32];
        for (int i = 0; i < content.length; i++) {
            content[i] = (byte) i;
        }

        serve(content, 3);

        byte[] buffer = new byte[10];
        smbRandomAccessFile.readFully(buffer);

        assertArrayEquals(Arrays.copyOf(content, buffer.length), buffer);
        assertEquals(buffer.length, smbRandomAccessFile.getFilePointer());
    }

    @Test
    @DisplayName("writeUTF(): an embedded NUL takes two bytes, as DataOutput encodes it")
    void writeUtfCountsAnEmbeddedNulAsTwoBytes() throws Exception {
        final SmbRandomAccessFile raf = spy(smbRandomAccessFile);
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
        final SmbRandomAccessFile raf = spy(smbRandomAccessFile);
        doNothing().when(raf).write(any(byte[].class), anyInt(), anyInt());

        assertThrows(SmbException.class, () -> raf.writeUTF("a".repeat(65536)));

        verify(raf, never()).write(any(byte[].class), anyInt(), anyInt());
    }
}
