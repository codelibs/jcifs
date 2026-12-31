package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.InetAddress;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SmbTransportBufferSizeTest {

    private static SmbTransport transport(final int clientSize, final int serverMaximum) throws Exception {
        final SmbTransport transport = new SmbTransport(UniAddress.getByName("127.0.0.1"), 445, (InetAddress) null, 0);
        transport.snd_buf_size = clientSize;
        transport.rcv_buf_size = clientSize;
        transport.server.maxBufferSize = serverMaximum;
        transport.limitBufferSizes();
        return transport;
    }

    @Test
    @DisplayName("sizes stay within the 16 bits the protocol carries")
    void sizesStayWithin16Bits() throws Exception {
        final SmbTransport transport = transport(1048576, 131072);

        assertEquals(0xFFFF, transport.snd_buf_size);
        assertEquals(0xFFFF, transport.rcv_buf_size);
    }

    @Test
    @DisplayName("smaller sizes are left as negotiated")
    void smallerSizesAreLeftAsNegotiated() throws Exception {
        final SmbTransport transport = transport(60416, 16644);

        assertEquals(16644, transport.snd_buf_size);
        assertEquals(60416, transport.rcv_buf_size);
    }
}
