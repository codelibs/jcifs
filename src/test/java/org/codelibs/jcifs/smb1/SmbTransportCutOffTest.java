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

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.net.InetAddress;
import java.util.Arrays;

import org.codelibs.jcifs.smb1.util.Encdec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A connection that ends in the middle of a reply has not delivered it.
 */
class SmbTransportCutOffTest {

    @Test
    @DisplayName("a read the connection ends in the middle of is not reported as read")
    void cutOffReadIsAnError() throws Exception {
        final int length = 100;
        final int data = 32 + 27;
        final byte[] frame = new byte[4 + data + length];
        Encdec.enc_uint32be(frame.length - 4, frame, 0);
        frame[4] = (byte) 0xFF;
        frame[5] = 'S';
        frame[6] = 'M';
        frame[7] = 'B';
        frame[8] = ServerMessageBlock.SMB_COM_READ_ANDX;
        frame[36] = 12; // word count
        frame[37] = (byte) 0xFF; // no further command
        frame[47] = (byte) length;
        frame[49] = (byte) data;
        frame[61] = (byte) length; // byte count

        final SmbTransport transport = new SmbTransport(new UniAddress(InetAddress.getLoopbackAddress()), 445, null, 0);
        transport.in = new ByteArrayInputStream(Arrays.copyOf(frame, frame.length - 50));
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(new byte[length], 0);
        response.command = ServerMessageBlock.SMB_COM_READ_ANDX;
        transport.peekKey();

        assertThrows(EOFException.class, () -> transport.doRecv(response));
    }
}
