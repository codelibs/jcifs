/* org.codelibs.jcifs.smb smb client library in Java
 * Copyright (C) 2008  "Michael B. Allen" <jcifs at samba dot org>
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

package org.codelibs.jcifs.smb.http;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.codelibs.jcifs.smb.CIFSContext;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * An NTLM message without a complete response is not an authentication attempt.
 */
@SuppressWarnings("deprecation")
class NtlmSspEmptyResponseTest {

    @ParameterizedTest
    @CsvSource({ "0, 0", "24, 0", "24, 1", "24, 23", "0, 8" })
    void refusesShortResponses(final int lmLength, final int ntLength) throws Exception {
        final HttpServletRequest request = mock(HttpServletRequest.class);
        final HttpServletResponse response = mock(HttpServletResponse.class);
        when(request.getHeader("Authorization")).thenReturn(type3(lmLength, ntLength));

        assertNull(NtlmSsp.authenticate(mock(CIFSContext.class), request, response, new byte[8]));

        verify(response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
    }

    /** A Type 3 message naming a user, with responses of the given lengths. */
    private static String type3(final int lmLength, final int ntLength) {
        final byte[] user = "alice".getBytes(StandardCharsets.US_ASCII);
        final ByteBuffer message = ByteBuffer.allocate(64 + 24 + user.length).order(ByteOrder.LITTLE_ENDIAN);
        message.put("NTLMSSP\0".getBytes(StandardCharsets.US_ASCII)).putInt(3);
        final int[][] fields = { { lmLength, 64 }, { ntLength, 64 }, { 0, 64 }, { user.length, 88 }, { 0, 64 }, { 0, 64 } };
        for (final int[] field : fields) { // LM, NT, domain, user, workstation, session key
            message.putShort((short) field[0]).putShort((short) field[0]).putInt(field[1]);
        }
        message.putInt(0x00000002); // OEM strings
        message.position(88);
        message.put(user);
        return "NTLM " + Base64.getEncoder().encodeToString(message.array());
    }
}
