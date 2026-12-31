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
package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.mockito.Mockito.mock;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.Socket;
import java.util.Properties;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.internal.SmbNegotiation;
import org.codelibs.jcifs.smb.internal.smb2.nego.PreauthIntegrityNegotiateContext;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateResponse;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SmbTransportNegotiateTest {

    private static void set(final Object target, final String name, final Object value) throws Exception {
        final Field field = SmbTransportImpl.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    /** An SMB 3.1.1 negotiate reply with one context, followed by bytes that none of its structures cover. */
    private static byte[] negotiateReply() {
        final int securityBuffer = 128;
        final int context = securityBuffer;
        final byte[] message = new byte[context + 8 + 6 + 4];
        message[0] = (byte) 0xFE;
        message[1] = 'S';
        message[2] = 'M';
        message[3] = 'B';
        message[4] = 64;
        message[14] = 1; // credits granted
        message[16] = 1; // SERVER_TO_REDIR
        SMBUtil.writeInt2(65, message, 64);
        SMBUtil.writeInt2(0x0311, message, 68);
        SMBUtil.writeInt2(1, message, 70); // context count
        SMBUtil.writeInt2(securityBuffer, message, 64 + 56);
        SMBUtil.writeInt4(context, message, 64 + 60);
        SMBUtil.writeInt2(PreauthIntegrityNegotiateContext.NEGO_CTX_PREAUTH_TYPE, message, context);
        SMBUtil.writeInt2(6, message, context + 2);
        SMBUtil.writeInt2(1, message, context + 8); // one hash algorithm, no salt
        SMBUtil.writeInt2(1, message, context + 12); // SHA-512
        message[message.length - 1] = 0x5A;
        return message;
    }

    @Test
    @DisplayName("the preauth integrity input is the whole negotiate reply as received")
    void preauthInputCoversWholeReply() throws Exception {
        final CIFSContext context = new BaseContext(new PropertyConfiguration(new Properties()));
        final SmbTransportImpl transport = new SmbTransportImpl(context, mock(Address.class), 445, null, 0, false);
        final byte[] message = negotiateReply();
        final byte[] framed = new byte[4 + message.length];
        framed[3] = (byte) message.length;
        System.arraycopy(message, 0, framed, 4, message.length);
        set(transport, "socket", mock(Socket.class));
        set(transport, "in", new ByteArrayInputStream(framed));
        set(transport, "out", new ByteArrayOutputStream());

        final Method negotiate = SmbTransportImpl.class.getDeclaredMethod("negotiate2", Smb2NegotiateResponse.class);
        negotiate.setAccessible(true);
        final SmbNegotiation negotiation = (SmbNegotiation) negotiate.invoke(transport, (Object) null);

        assertArrayEquals(message, negotiation.getResponseRaw());
    }
}
