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
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.net.InetAddress;

import org.codelibs.jcifs.smb1.util.Encdec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A reply the client goes on from has to have verified, whatever its status says.
 */
class SmbTransportSignatureStatusTest {

    @ParameterizedTest(name = "error code {0}")
    @ValueSource(ints = { 0x80000005, 0xC0000016, 0x00EA0001 })
    @DisplayName("a status that is carried on from does not get a reply past the signature check")
    void anUnverifiedReplyWithAContinuingStatusFails(final int errorCode) throws Exception {
        final SmbTransport transport = transport();
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(new byte[0], 0);
        receive(transport, response, errorCode);

        assertThrows(SmbException.class, () -> transport.checkStatus(new SmbComReadAndX(), response));
    }

    @Test
    @DisplayName("one message of a reply that did not verify is not made good by the next")
    void anUnverifiedMessageOfAReplyStaysSo() throws Exception {
        final SmbTransport transport = transport();
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(new byte[0], 0);
        response.verifyFailed = true;
        transport.digest = new SigningDigest(new byte[40], false) {
            @Override
            boolean verify(final byte[] data, final int offset, final ServerMessageBlock reply) {
                return reply.verifyFailed = false;
            }
        };
        receive(transport, response, 0);

        assertTrue(response.verifyFailed);
    }

    @Test
    @DisplayName("an error reply to a read is verified although its response carried data before")
    void anErrorReplyAfterDataIsVerified() throws Exception {
        final SmbTransport transport = transport();
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(new byte[100], 0);
        // left behind by the read before this one, as the same response is used for every chunk
        response.dataLength = 100;
        final byte[] frame = new byte[4 + 32 + 3]; // an error reply has no parameter words
        Encdec.enc_uint32be(frame.length - 4, frame, 0);
        frame[4] = (byte) 0xFF;
        frame[5] = 'S';
        frame[6] = 'M';
        frame[7] = 'B';
        frame[8] = ServerMessageBlock.SMB_COM_READ_ANDX;
        Encdec.enc_uint32le(0xC0000054, frame, 9);
        transport.in = new ByteArrayInputStream(frame);
        response.command = ServerMessageBlock.SMB_COM_READ_ANDX;
        transport.peekKey();
        transport.doRecv(response);

        assertTrue(response.verifyFailed);
    }

    private static SmbTransport transport() throws Exception {
        final SmbTransport transport = new SmbTransport(new UniAddress(InetAddress.getLoopbackAddress()), 445, null, 0);
        transport.digest = new SigningDigest(new byte[40], false);
        return transport;
    }

    /** Receives a READ_ANDX reply with the given status and no data, signed with nothing. */
    private static void receive(final SmbTransport transport, final SmbComReadAndXResponse response, final int errorCode) throws Exception {
        final byte[] frame = new byte[4 + 32 + 27];
        Encdec.enc_uint32be(frame.length - 4, frame, 0);
        frame[4] = (byte) 0xFF;
        frame[5] = 'S';
        frame[6] = 'M';
        frame[7] = 'B';
        frame[8] = ServerMessageBlock.SMB_COM_READ_ANDX;
        Encdec.enc_uint32le(errorCode, frame, 9);
        frame[36] = 12; // word count
        frame[37] = (byte) 0xFF; // no further command
        frame[49] = 32 + 27; // data offset

        transport.in = new ByteArrayInputStream(frame);
        response.command = ServerMessageBlock.SMB_COM_READ_ANDX;
        transport.peekKey();
        transport.doRecv(response);
    }
}
