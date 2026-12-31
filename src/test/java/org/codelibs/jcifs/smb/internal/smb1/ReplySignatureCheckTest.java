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
package org.codelibs.jcifs.smb.internal.smb1;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Properties;

import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.impl.NtStatus;
import org.codelibs.jcifs.smb.internal.SMBProtocolDecodingException;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndXResponse;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A reply on a signed session is checked, whatever was done with its response object before and whatever its status.
 */
class ReplySignatureCheckTest {

    @ParameterizedTest(name = "status {0}")
    @ValueSource(ints = { 0, NtStatus.NT_STATUS_BUFFER_OVERFLOW })
    @DisplayName("a reply that does not verify is rejected")
    void rejected(final int status) throws Exception {
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(new PropertyConfiguration(new Properties()), new byte[4], 0);
        final SMB1SigningDigest digest = mock(SMB1SigningDigest.class);
        when(digest.verify(any(), anyInt(), anyInt(), anyInt(), any())).thenReturn(true);
        response.setDigest(digest);
        // the transport does this to every response just before it sends the request
        response.reset();

        final byte[] reply = new byte[96];
        reply[4] = (byte) 0xFF;
        reply[5] = 'S';
        reply[6] = 'M';
        reply[7] = 'B';
        reply[8] = 0x2E;
        SMBUtil.writeInt4(status, reply, 9);
        reply[36] = 12;
        reply[37] = (byte) 0xFF;

        assertThrows(SMBProtocolDecodingException.class, () -> response.decode(reply, 4));
    }
}
