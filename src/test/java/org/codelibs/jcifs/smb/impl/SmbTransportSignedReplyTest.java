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
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.Credentials;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockResponse;
import org.codelibs.jcifs.smb.internal.SMBProtocolDecodingException;
import org.codelibs.jcifs.smb.internal.SmbNegotiationResponse;
import org.codelibs.jcifs.smb.internal.smb2.Smb2Constants;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EchoRequest;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EchoResponse;
import org.codelibs.jcifs.smb.internal.smb2.Smb2SigningDigest;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.Smb2IoctlRequest;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.Smb2IoctlResponse;
import org.codelibs.jcifs.smb.internal.smb2.session.Smb2SessionSetupResponse;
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
    private static final int STATUS_USER_SESSION_DELETED = 0xC0000203;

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

    private void receive(final Response response, final byte[] message) throws Exception {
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

    @Test
    @DisplayName("a signed final SESSION_SETUP reply with an empty token is received as long as it is")
    void emptyTokenSessionSetupReplyIsAccepted() throws Exception {
        final byte[] message = Arrays.copyOf(reply(STATUS_SUCCESS), 64 + 9);
        message[12] = 0x01; // SESSION_SETUP
        message[64] = 9; // structure size; security buffer offset and length stay zero
        final Smb2SessionSetupResponse response = new Smb2SessionSetupResponse(this.configuration);
        response.setDigest(this.clientDigest);
        response.retainPayload();
        signed(message);

        assertDoesNotThrow(() -> receive(response, message));
        assertArrayEquals(message, response.getRawPayload());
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

    /** A reply that carries the SIGNED flag and a signature that neither verifies nor echoes the request's. */
    private byte[] badlySigned(final int status) {
        final byte[] message = reply(status);
        message[16] |= 0x08; // SIGNED
        System.arraycopy(this.sentSignature, 0, message, 48, 16);
        message[48] ^= 1;
        return message;
    }

    @Test
    @DisplayName("USER_SESSION_DELETED is accepted unsigned, and can only produce that error")
    void unsignedSessionDeletedIsAccepted() throws Exception {
        final Smb2EchoResponse response = send();

        assertDoesNotThrow(() -> receive(response, reply(STATUS_USER_SESSION_DELETED)));
        assertOnlyFailsAsSessionDeleted(response);
    }

    @Test
    @DisplayName("USER_SESSION_DELETED is accepted with a signature that does not verify, and can only produce that error")
    void badlySignedSessionDeletedIsAccepted() throws Exception {
        final Smb2EchoResponse response = send();

        assertDoesNotThrow(() -> receive(response, badlySigned(STATUS_USER_SESSION_DELETED)));
        assertOnlyFailsAsSessionDeleted(response);
    }

    private void assertOnlyFailsAsSessionDeleted(final Smb2EchoResponse response) {
        final SmbException e = assertThrows(SmbException.class, () -> check(response));
        assertEquals(STATUS_USER_SESSION_DELETED, e.getNtStatus());
    }

    /** Session expiry, the errors Samba's client also tolerates, and ordinary errors. */
    @ParameterizedTest
    @ValueSource(ints = { 0, 0xC000035C, 0xC00000C9, 0xC0000128, 0xC000000D, STATUS_ACCESS_DENIED })
    @DisplayName("the same reply with any other status is refused")
    void otherStatusWithBadSignatureIsRefused(final int status) throws Exception {
        final Smb2EchoResponse response = send();
        final byte[] message = badlySigned(status);

        assertRefused(response, message);
    }

    /** A referral or a symbolic link target would otherwise be followed. */
    @ParameterizedTest
    @ValueSource(ints = { 0xC0000257, 0x8000002D, STATUS_USER_SESSION_DELETED - 1 })
    @DisplayName("the status of a reply that did not verify is not acted on")
    void statusOfRefusedReplyIsNotActedOn(final int status) throws Exception {
        final Smb2EchoResponse response = send();
        assertRefused(response, reply(status));

        assertThrows(SMBSignatureValidationException.class, () -> check(response));
    }

    @Test
    @DisplayName("a response that was marked failed without being decoded does not read as success")
    void undecodedResponseIsNotSuccess() throws Exception {
        final Smb2EchoResponse response = send();
        response.exception(new SMBProtocolDecodingException("an earlier message of the chain was bad"));

        assertThrows(SmbException.class, () -> check(response));
    }

    /** The head of a compound chain verified and a later message did not: every member is marked with the failure. */
    @Test
    @DisplayName("a verification failure later in a chain is reported before the undecoded state of the head")
    void verificationFailureInChainTakesPriority() throws Exception {
        final Smb2EchoRequest request = new Smb2EchoRequest(this.configuration);
        request.chain(new Smb2EchoRequest(this.configuration));
        final Smb2EchoResponse head = request.initResponse(this.cifsContext);
        final Smb2EchoResponse second = (Smb2EchoResponse) head.getNextResponse();
        second.setDigest(this.clientDigest);
        second.setReadSize(reply(STATUS_SUCCESS).length);
        assertThrows(SMBProtocolDecodingException.class, () -> second.decode(reply(STATUS_SUCCESS), 0));
        final Exception failure = new SMBProtocolDecodingException("Signature verification failed");
        head.exception(failure);
        second.exception(failure);

        final Method checkStatus = SmbTransportImpl.class.getDeclaredMethod("checkStatus", CommonServerMessageBlockRequest.class,
                CommonServerMessageBlockResponse.class);
        checkStatus.setAccessible(true);
        final InvocationTargetException e =
                assertThrows(InvocationTargetException.class, () -> checkStatus.invoke(this.transport, request, head));

        assertEquals(SMBSignatureValidationException.class, e.getCause().getClass());
    }

    private void check(final Smb2EchoResponse response) throws SmbException {
        this.transport.checkStatus2(new Smb2EchoRequest(this.configuration), response);
    }

    /** Errors a server may report before it gets as far as signing, leaving the signature empty or echoing the request's. */
    @ParameterizedTest
    @ValueSource(ints = { 0xC00000C9, 0xC0000128, 0xC000000D })
    @DisplayName("an early error is accepted with a zero or echoed signature, and can only produce that error")
    void earlyErrorIsAcceptedWithZeroOrEchoedSignature(final int status) throws Exception {
        final Smb2EchoResponse zero = send();
        assertDoesNotThrow(() -> receive(zero, reply(status)));
        assertThrows(SmbException.class, () -> check(zero));

        final Smb2EchoResponse echoed = send();
        final byte[] echo = reply(status);
        echo[16] |= 0x08; // SIGNED
        System.arraycopy(this.sentSignature, 0, echo, 48, 16);
        assertDoesNotThrow(() -> receive(echoed, echo));
        assertThrows(SmbException.class, () -> check(echoed));
    }

    /** STATUS_INVALID_PARAMETER is not an error for every IOCTL, and then the reply carries output data. */
    @Test
    @DisplayName("an unsigned IOCTL reply with data is refused whatever its status")
    void unsignedIoctlDataIsRefused() throws Exception {
        final byte[] message = new byte[64 + 48 + 12];
        System.arraycopy(reply(STATUS_SUCCESS), 0, message, 0, 64);
        message[8] = 0x0D;
        message[11] = (byte) 0xC0; // STATUS_INVALID_PARAMETER
        message[12] = 0x0B; // IOCTL
        message[64] = 49;
        final int copyChunk = Smb2IoctlRequest.FSCTL_SRV_COPYCHUNK;
        for (int i = 0; i < 4; i++) {
            message[68 + i] = (byte) (copyChunk >>> 8 * i);
        }
        message[96] = 112; // output offset
        message[100] = 12; // output count

        final Smb2IoctlResponse response = new Smb2IoctlRequest(this.configuration, copyChunk).initResponse(this.cifsContext);
        response.setDigest(this.clientDigest);
        response.setReadSize(message.length);

        final SMBProtocolDecodingException e = assertThrows(SMBProtocolDecodingException.class, () -> response.decode(message, 0));
        assertTrue(e.getMessage().contains("Signature verification failed"), e.getMessage());
    }

    private static final int STATUS_FILE_CLOSED = 0xC0000128;
    private static final int STATUS_NETWORK_NAME_DELETED = 0xC00000C9;

    /** MS-SMB2 3.2.5.14.12: an answer to the negotiate validation that is not signed ends the connection. */
    @ParameterizedTest
    @ValueSource(ints = { STATUS_FILE_CLOSED, STATUS_NETWORK_NAME_DELETED })
    @DisplayName("an early error answering the negotiate validation is refused unless it is signed")
    void unsignedNegotiateValidationErrorIsRefused(final int status) {
        final Smb2IoctlResponse validation = ioctlResponse(Smb2IoctlRequest.FSCTL_VALIDATE_NEGOTIATE_INFO);
        final byte[] message = ioctlError(status);
        validation.setReadSize(message.length);

        final SMBProtocolDecodingException e = assertThrows(SMBProtocolDecodingException.class, () -> validation.decode(message, 0));
        assertTrue(e.getMessage().contains("Signature verification failed"), e.getMessage());

        final Smb2IoctlResponse other = ioctlResponse(Smb2IoctlRequest.FSCTL_DFS_GET_REFERRALS);
        final byte[] same = ioctlError(status);
        other.setReadSize(same.length);
        assertDoesNotThrow(() -> other.decode(same, 0));
    }

    @Test
    @DisplayName("a signed error answering the negotiate validation is accepted")
    void signedNegotiateValidationErrorIsAccepted() {
        final Smb2IoctlResponse validation = ioctlResponse(Smb2IoctlRequest.FSCTL_VALIDATE_NEGOTIATE_INFO);
        final byte[] message = signed(ioctlError(STATUS_FILE_CLOSED));
        validation.setReadSize(message.length);

        assertDoesNotThrow(() -> validation.decode(message, 0));
    }

    private Smb2IoctlResponse ioctlResponse(final int controlCode) {
        final Smb2IoctlResponse response = new Smb2IoctlRequest(this.configuration, controlCode).initResponse(this.cifsContext);
        response.setDigest(this.clientDigest);
        return response;
    }

    private static byte[] ioctlError(final int status) {
        final byte[] message = reply(status);
        message[12] = 0x0B; // IOCTL
        return message;
    }
}
