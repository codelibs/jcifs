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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.EnumSet;
import java.util.Set;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.Credentials;
import org.codelibs.jcifs.smb.internal.SMBProtocolDecodingException;
import org.codelibs.jcifs.smb.internal.SmbNegotiationResponse;
import org.codelibs.jcifs.smb.internal.smb2.Smb2Constants;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EchoRequest;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EchoResponse;
import org.codelibs.jcifs.smb.internal.smb2.Smb2SigningDigest;
import org.codelibs.jcifs.smb.util.transport.Request;
import org.codelibs.jcifs.smb.util.transport.Response;
import org.codelibs.jcifs.smb.util.transport.Transport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * The reply to a signed request, taken through the transport's send path: the response is reset and registered, the
 * request is encoded and signed, and the reply is then received into the same response. Decoding tests that hand a
 * digest straight to a response cannot show whether it still has one by the time a reply arrives.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SmbTransportSignedReplyTest {

    private static final int STATUS_SUCCESS = 0;
    private static final int STATUS_ACCESS_DENIED = 0xC0000022;

    @Mock
    private CIFSContext cifsContext;
    @Mock
    private Configuration configuration;
    @Mock
    private Credentials credentials;
    @Mock
    private CredentialsInternal credentialsInternal;
    @Mock
    private Address address;

    private SmbTransportImpl transport;
    private Smb2SigningDigest clientDigest;
    private Smb2SigningDigest serverDigest;
    private byte[] sentSignature;

    @BeforeEach
    void setup() throws Exception {
        when(this.cifsContext.getConfig()).thenReturn(this.configuration);
        when(this.configuration.getMaximumBufferSize()).thenReturn(65536);
        when(this.configuration.isRequireSecureNegotiate()).thenReturn(true);
        when(this.cifsContext.getCredentials()).thenReturn(this.credentials);
        when(this.credentials.unwrap(CredentialsInternal.class)).thenReturn(this.credentialsInternal);
        when(this.credentialsInternal.clone()).thenReturn(this.credentialsInternal);
        when(this.cifsContext.getBufferCache()).thenReturn(new BufferCacheImpl(4, 131072));

        this.transport = new SmbTransportImpl(this.cifsContext, this.address, 445, null, 0, false);
        set("smb2", Boolean.TRUE);
        set("negotiated", mock(SmbNegotiationResponse.class));
        this.clientDigest = new Smb2SigningDigest(new byte[16], Smb2Constants.SMB2_DIALECT_0210, null);
        this.serverDigest = new Smb2SigningDigest(new byte[16], Smb2Constants.SMB2_DIALECT_0210, null);
    }

    private void set(final String name, final Object value) throws Exception {
        final Field field = SmbTransportImpl.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(this.transport, value);
    }

    private Smb2EchoResponse send() throws Exception {
        final ByteArrayOutputStream wire = new ByteArrayOutputStream();
        set("out", wire);
        final Smb2EchoRequest request = new Smb2EchoRequest(this.configuration);
        request.setDigest(this.clientDigest);
        final Smb2EchoResponse response = request.initResponse(this.cifsContext);

        final Method doSend = Transport.class.getDeclaredMethod("doSend", Request.class, Response.class, Set.class, long.class);
        doSend.setAccessible(true);
        try {
            doSend.invoke(this.transport, request, response, EnumSet.noneOf(RequestParam.class), 30000L);
        } catch (final InvocationTargetException e) {
            throw (Exception) e.getCause();
        }
        this.sentSignature = new byte[16];
        System.arraycopy(wire.toByteArray(), 4 + 48, this.sentSignature, 0, 16);
        return response;
    }

    /** An ECHO reply with the signed flag clear and a zero signature. */
    private static byte[] reply(final int status) {
        final byte[] body = status == STATUS_SUCCESS ? new byte[] { 4, 0, 0, 0 } : new byte[] { 9, 0, 0, 0, 0, 0, 0, 0, 0 };
        final byte[] message = new byte[64 + body.length];
        message[0] = (byte) 0xFE;
        message[1] = 'S';
        message[2] = 'M';
        message[3] = 'B';
        message[4] = 64;
        for (int i = 0; i < 4; i++) {
            message[8 + i] = (byte) (status >>> 8 * i);
        }
        message[12] = 0x0D; // ECHO
        message[14] = 1; // credits granted
        message[16] = 1; // SERVER_TO_REDIR
        System.arraycopy(body, 0, message, 64, body.length);
        return message;
    }

    private byte[] signed(final byte[] message) {
        this.serverDigest.sign(message, 0, message.length, null, null);
        return message;
    }

    private void receive(final Smb2EchoResponse response, final byte[] message) throws Exception {
        final Field buffer = SmbTransportImpl.class.getDeclaredField("sbuf");
        buffer.setAccessible(true);
        final byte[] sbuf = (byte[]) buffer.get(this.transport);
        sbuf[0] = 0;
        sbuf[1] = 0;
        sbuf[2] = 0;
        sbuf[3] = (byte) message.length;
        System.arraycopy(message, 0, sbuf, 4, 64);
        set("in", new ByteArrayInputStream(message, 64, message.length - 64));
        this.transport.doRecv(response);
    }

    private void assertRefused(final Smb2EchoResponse response, final byte[] message) {
        final SMBProtocolDecodingException e = assertThrows(SMBProtocolDecodingException.class, () -> receive(response, message));
        assertTrue(e.getMessage().contains("Signature verification failed"), e.getMessage());
        assertTrue(response.isVerifyFailed());
    }

    @Test
    @DisplayName("a correctly signed reply to a signed request is accepted")
    void signedReplyIsAccepted() throws Exception {
        final Smb2EchoResponse response = send();

        assertDoesNotThrow(() -> receive(response, signed(reply(STATUS_SUCCESS))));
    }

    @ParameterizedTest
    @ValueSource(ints = { STATUS_SUCCESS, STATUS_ACCESS_DENIED })
    @DisplayName("an unsigned reply to a signed request is refused")
    void unsignedReplyIsRefused(final int status) throws Exception {
        assertRefused(send(), reply(status));
    }

    @Test
    @DisplayName("a reply with a wrong signature is refused")
    void wronglySignedReplyIsRefused() throws Exception {
        final Smb2EchoResponse response = send();
        final byte[] message = signed(reply(STATUS_SUCCESS));
        message[48] ^= 1;

        assertRefused(response, message);
    }

    /**
     * STATUS_USER_SESSION_DELETED and STATUS_NETWORK_SESSION_EXPIRED start re-authentication. Samba answers the
     * former with the signed flag set and a signature that does not verify.
     */
    @ParameterizedTest
    @ValueSource(ints = { 0xC0000203, 0xC000035C })
    @DisplayName("a session loss status is accepted whether unsigned or carrying a signature that does not verify")
    void sessionLossStatusIsAccepted(final int status) throws Exception {
        final Smb2EchoResponse unsigned = send();
        assertDoesNotThrow(() -> receive(unsigned, reply(status)));

        final Smb2EchoResponse junk = send();
        final byte[] message = reply(status);
        message[16] |= 0x08; // SIGNED
        System.arraycopy(this.sentSignature, 0, message, 48, 16);
        assertDoesNotThrow(() -> receive(junk, message));
    }

    /** Errors a server may report before it gets as far as signing, echoing the request's header. */
    @ParameterizedTest
    @ValueSource(ints = { 0xC00000C9, 0xC0000128, 0xC000000D })
    @DisplayName("an early error is accepted with a zero or echoed signature, not with any other")
    void earlyErrorIsAcceptedWithZeroOrEchoedSignature(final int status) throws Exception {
        final Smb2EchoResponse zero = send();
        assertDoesNotThrow(() -> receive(zero, reply(status)));

        final Smb2EchoResponse echoed = send();
        final byte[] echo = reply(status);
        echo[16] |= 0x08; // SIGNED
        System.arraycopy(this.sentSignature, 0, echo, 48, 16);
        assertDoesNotThrow(() -> receive(echoed, echo));

        final Smb2EchoResponse other = send();
        final byte[] wrong = reply(status);
        wrong[16] |= 0x08;
        wrong[48] = 1;
        assertRefused(other, wrong);
    }

    @Test
    @DisplayName("where signing is not required an unsigned reply is accepted, a wrongly signed one is not")
    void optionalSigning() throws Exception {
        this.clientDigest.setSignatureRequired(false);

        final Smb2EchoResponse unsigned = send();
        assertDoesNotThrow(() -> receive(unsigned, reply(STATUS_SUCCESS)));

        final Smb2EchoResponse wrong = send();
        final byte[] message = signed(reply(STATUS_SUCCESS));
        message[48] ^= 1;
        assertRefused(wrong, message);
    }
}
