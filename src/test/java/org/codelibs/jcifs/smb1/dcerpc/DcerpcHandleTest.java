package org.codelibs.jcifs.smb1.dcerpc;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.codelibs.jcifs.smb1.dcerpc.msrpc.MsrpcShareEnum;
import org.codelibs.jcifs.smb1.dcerpc.ndr.NdrBuffer;
import org.codelibs.jcifs.smb1.util.Encdec;
import org.junit.jupiter.api.Test;

/**
 * Tests for the allocation hint of request PDUs sent through {@link DcerpcHandle}.
 */
class DcerpcHandleTest {

    @Test
    void shareEnumerationHintExcludesTheHeaderAtAnyBufferOffset() throws IOException {
        for (final int start : new int[] { 0, 32 }) {
            final byte[] data = new byte[start + 100];
            final NdrBuffer buffer = new NdrBuffer(data, start);
            new MsrpcShareEnum("192.168.1.254").encode(buffer);
            assertEquals(start + 100, buffer.getIndex());
            assertEquals(100, Encdec.dec_uint16le(data, start + 8));
            assertEquals(76, Encdec.dec_uint32le(data, start + 16));
        }
    }

    @Test
    void eachFragmentAdvertisesTheRemainingStubLength() throws IOException {
        final List<byte[]> fragments = new ArrayList<>();
        final DcerpcHandle pipe = new DcerpcHandle() {
            @Override
            public void bind() {
                // Already bound.
            }

            @Override
            protected void doSendFragment(final byte[] buf, final int off, final int length, final boolean isDirect) {
                fragments.add(Arrays.copyOfRange(buf, off, off + length));
            }

            @Override
            protected void doReceiveFragment(final byte[] buf, final boolean isDirect) {
                // Return an empty share enumeration in a single response fragment.
                Arrays.fill(buf, 0, 48, (byte) 0);
                buf[0] = 5; // RPC version
                buf[2] = 2; // response
                buf[3] = DCERPC_FIRST_FRAG | DCERPC_LAST_FRAG;
                buf[4] = 0x10; // little-endian data representation
                Encdec.enc_uint16le((short) 48, buf, 8);
                Encdec.enc_uint32le(24, buf, 16);
            }

            @Override
            public void close() {
                // Nothing to close.
            }
        };
        pipe.sendrecv(new MsrpcShareEnum("a".repeat(5000)));

        assertEquals(3, fragments.size());
        int remaining = 0;
        for (int i = fragments.size() - 1; i >= 0; i--) {
            final byte[] fragment = fragments.get(i);
            assertEquals(fragment.length, Encdec.dec_uint16le(fragment, 8));
            remaining += fragment.length - 24;
            assertEquals(remaining, Encdec.dec_uint32le(fragment, 16), "alloc_hint in fragment " + i);
        }
    }
}
