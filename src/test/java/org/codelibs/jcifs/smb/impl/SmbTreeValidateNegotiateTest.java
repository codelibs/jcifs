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
 */
package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.Encodable;
import org.codelibs.jcifs.smb.internal.smb2.Smb2SigningDigest;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.Smb2IoctlRequest;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.Smb2IoctlResponse;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateRequest;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateResponse;
import org.codelibs.jcifs.smb.internal.smb2.tree.Smb2TreeConnectRequest;
import org.codelibs.jcifs.smb.internal.smb2.tree.Smb2TreeConnectResponse;
import org.codelibs.jcifs.smb.util.transport.TransportException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * When a tree connect validates the negotiation, what it sends and what it makes of the answer.
 */
class SmbTreeValidateNegotiateTest {

    private static final int STATUS_SUCCESS = 0;
    private static final int STATUS_ACCESS_DENIED = 0xC0000022;
    private static final int STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034;

    private static final int CLIENT_CAPABILITIES = 0x45;
    private static final int CLIENT_SECURITY_MODE = 1;
    private static final int SERVER_CAPABILITIES = 0x7F;
    private static final int SERVER_SECURITY_MODE = 3;

    private final SmbSessionImpl session = mock(SmbSessionImpl.class);
    private final SmbTransportImpl transport = mock(SmbTransportImpl.class);
    private final Configuration config = mock(Configuration.class);
    private final CIFSContext context = mock(CIFSContext.class);
    private final Smb2NegotiateResponse negotiated = mock(Smb2NegotiateResponse.class);
    private final Smb2NegotiateRequest offered = mock(Smb2NegotiateRequest.class);

    private final byte[] clientGuid = filled(0x11);
    private final byte[] serverGuid = filled(0x22);

    private final List<Smb2IoctlRequest> validations = new ArrayList<>();

    /** The answer to the validation: status, and the output of a successful one. */
    private int status = STATUS_SUCCESS;
    private byte[] output;
    private int outputOffset = 112;

    private static byte[] filled(final int value) {
        final byte[] bytes = new byte[16];
        java.util.Arrays.fill(bytes, (byte) value);
        return bytes;
    }

    @BeforeEach
    void setup() throws Exception {
        when(this.session.getConfig()).thenReturn(this.config);
        when(this.session.getContext()).thenReturn(this.context);
        when(this.session.getTransport()).thenReturn(this.transport);
        when(this.session.acquire()).thenReturn(this.session);
        when(this.session.isConnected()).thenReturn(true);
        when(this.session.getTargetHost()).thenReturn("server");
        when(this.session.getDigest()).thenReturn(mock(Smb2SigningDigest.class));
        when(this.context.getConfig()).thenReturn(this.config);
        when(this.config.isRequireSecureNegotiate()).thenReturn(true);
        when(this.config.isValidateNegotiate()).thenReturn(true);
        when(this.config.getTransactionBufferSize()).thenReturn(65024);
        when(this.transport.isSMB2()).thenReturn(true);
        when(this.transport.getContext()).thenReturn(this.context);
        when(this.transport.getNegotiateResponse()).thenReturn(this.negotiated);
        when(this.transport.getNegotiateRequest()).thenReturn(this.offered);

        dialect(DialectVersion.SMB302);
        when(this.negotiated.getCapabilities()).thenReturn(SERVER_CAPABILITIES);
        when(this.negotiated.getSecurityMode()).thenReturn(SERVER_SECURITY_MODE);
        when(this.negotiated.getServerGuid()).thenReturn(this.serverGuid);
        when(this.offered.getCapabilities()).thenReturn(CLIENT_CAPABILITIES);
        when(this.offered.getClientGuid()).thenReturn(this.clientGuid);
        when(this.offered.getSecurityMode()).thenReturn(CLIENT_SECURITY_MODE);
        when(this.offered.getDialects()).thenReturn(new int[] { 0x202, 0x210, 0x300, 0x302 });

        this.output = output(SERVER_CAPABILITIES, this.serverGuid, SERVER_SECURITY_MODE, 0x302);

        final Smb2TreeConnectResponse connected = mock(Smb2TreeConnectResponse.class);
        when(connected.isValidTid()).thenReturn(true);
        when(connected.getTid()).thenReturn(1);
        when(this.session.send(any(), any())).thenReturn(connected);
        when(this.session.send(any(), any(), anySet())).thenAnswer(invocation -> {
            final Smb2IoctlRequest request = invocation.getArgument(0);
            this.validations.add(request);
            return answer(request);
        });
    }

    private void dialect(final DialectVersion dialect) {
        when(this.negotiated.getSelectedDialect()).thenReturn(dialect);
        when(this.negotiated.getDialectRevision()).thenReturn(dialect.getDialect());
    }

    private Smb2IoctlResponse answer(final Smb2IoctlRequest request) throws Exception {
        final Smb2IoctlResponse response = request.initResponse(this.context);
        final byte[] message = this.status == STATUS_SUCCESS ? success(this.output, this.outputOffset) : error(this.status);
        response.setReadSize(message.length);
        response.decode(message, 0);
        if (this.status != STATUS_SUCCESS) {
            throw new SmbException(this.status, null);
        }
        return response;
    }

    private static byte[] output(final int capabilities, final byte[] guid, final int securityMode, final int dialect) {
        return ByteBuffer.allocate(24)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(capabilities)
                .put(guid)
                .putShort((short) securityMode)
                .putShort((short) dialect)
                .array();
    }

    private static ByteBuffer header(final int size, final int command, final int status) {
        final ByteBuffer message = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        message.put(new byte[] { (byte) 0xFE, 'S', 'M', 'B' }).putShort((short) 64);
        message.putInt(8, status);
        message.putShort(12, (short) command);
        message.putInt(16, 1); // SERVER_TO_REDIR
        return message;
    }

    private static byte[] success(final byte[] output, final int offset) {
        // Room for a full answer, as in the receive buffer, whatever length is announced
        final ByteBuffer message = header(offset + 24, 0x0B, STATUS_SUCCESS);
        message.putShort(64, (short) 49);
        message.putInt(68, Smb2IoctlRequest.FSCTL_VALIDATE_NEGOTIATE_INFO);
        message.putInt(96, offset); // output offset
        message.putInt(100, output.length);
        message.position(offset);
        message.put(output);
        return message.array();
    }

    private static byte[] error(final int status) {
        final ByteBuffer message = header(64 + 9, 0x0B, status);
        message.putShort(64, (short) 9);
        return message.array();
    }

    private SmbTreeImpl connect() throws Exception {
        final SmbTreeImpl tree = new SmbTreeImpl(this.session, "SHARE", null);
        tree.treeConnect(null, null);
        return tree;
    }

    private static Object field(final Object target, final String name) throws Exception {
        final Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    @ParameterizedTest
    @EnumSource(value = DialectVersion.class, names = { "SMB300", "SMB302" })
    @DisplayName("SMB 3.0 and 3.0.2 send what the NEGOTIATE request on the wire contained")
    void sendsWhatWasNegotiated(final DialectVersion dialect) throws Exception {
        dialect(dialect);
        this.output = output(SERVER_CAPABILITIES, this.serverGuid, SERVER_SECURITY_MODE, dialect.getDialect());

        assertTrue(connect().isConnected());

        assertEquals(1, this.validations.size());
        final Smb2IoctlRequest request = this.validations.get(0);
        final Encodable input = (Encodable) field(request, "inputData");
        final byte[] sent = new byte[input.size()];
        input.encode(sent, 0);
        final byte[] expected = ByteBuffer.allocate(32)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(CLIENT_CAPABILITIES)
                .put(this.clientGuid)
                .putShort((short) CLIENT_SECURITY_MODE)
                .putShort((short) 4)
                .putShort((short) 0x202)
                .putShort((short) 0x210)
                .putShort((short) 0x300)
                .putShort((short) 0x302)
                .array();
        assertArrayEquals(expected, sent);
        assertEquals(24, field(request, "maxOutputResponse"));
        assertEquals(Smb2IoctlRequest.SMB2_O_IOCTL_IS_FSCTL, field(request, "flags"));
    }

    @ParameterizedTest
    @EnumSource(value = DialectVersion.class, names = { "SMB202", "SMB210", "SMB311" })
    @DisplayName("other dialects send nothing")
    void otherDialectsSendNothing(final DialectVersion dialect) throws Exception {
        dialect(dialect);

        assertTrue(connect().isConnected());
        assertTrue(this.validations.isEmpty());
    }

    @Test
    @DisplayName("a session without a signing key, as for a guest or anonymous one, sends nothing")
    void unsignedSessionSendsNothing() throws Exception {
        when(this.session.getDigest()).thenReturn(null);

        assertTrue(connect().isConnected());
        assertTrue(this.validations.isEmpty());
    }

    @Test
    @DisplayName("requireSecureNegotiate=false sends nothing")
    void turnedOffSendsNothing() throws Exception {
        when(this.config.isRequireSecureNegotiate()).thenReturn(false);

        assertTrue(connect().isConnected());
        assertTrue(this.validations.isEmpty());
    }

    @Test
    @DisplayName("validateNegotiate=false, the default, sends nothing")
    void notEnabledSendsNothing() throws Exception {
        when(this.config.isValidateNegotiate()).thenReturn(false);

        assertTrue(connect().isConnected());
        assertTrue(this.validations.isEmpty());
    }

    private void assertRefused() throws Exception {
        final SmbTreeImpl tree = new SmbTreeImpl(this.session, "SHARE", null);

        assertThrows(SMBProtocolDowngradeException.class, () -> tree.treeConnect(null, null));
        assertFalse(tree.isConnected());
        verify(this.transport).disconnect(true);
    }

    @ParameterizedTest
    @ValueSource(strings = { "capabilities", "guid", "securityMode", "dialect", "length" })
    @DisplayName("an answer that differs from the NEGOTIATE response ends the connection")
    void differingAnswerIsRefused(final String what) throws Exception {
        this.output = switch (what) {
        case "capabilities" -> output(SERVER_CAPABILITIES ^ 1, this.serverGuid, SERVER_SECURITY_MODE, 0x302);
        case "guid" -> output(SERVER_CAPABILITIES, this.clientGuid, SERVER_SECURITY_MODE, 0x302);
        case "securityMode" -> output(SERVER_CAPABILITIES, this.serverGuid, 1, 0x302);
        case "dialect" -> output(SERVER_CAPABILITIES, this.serverGuid, SERVER_SECURITY_MODE, 0x300);
        default -> java.util.Arrays.copyOf(this.output, 22);
        };

        assertRefused();
    }

    /** Servers differ in how they pad the output, so it is read from where the reply says it is. */
    @ParameterizedTest
    @ValueSource(ints = { 112, 116, 120, 128 })
    @DisplayName("an answer is read from the offset the server gives, however it pads")
    void paddedAnswerIsAccepted(final int offset) throws Exception {
        this.outputOffset = offset;

        assertTrue(connect().isConnected());
        assertEquals(1, this.validations.size());
    }

    @Test
    @DisplayName("STATUS_ACCESS_DENIED ends the connection")
    void accessDeniedIsRefused() throws Exception {
        this.status = STATUS_ACCESS_DENIED;

        assertRefused();
    }

    /** NOT_SUPPORTED, INVALID_DEVICE_REQUEST, FILE_CLOSED, INVALID_PARAMETER, FS_DRIVER_REQUIRED and any other. */
    @ParameterizedTest
    @ValueSource(ints = { 0xC00000BB, 0xC0000010, 0xC0000128, 0xC000000D, 0xC000019C, 0xC0000001 })
    @DisplayName("a server that answers with another error, as one without this request does, stays usable")
    void otherErrorsAreTolerated(final int error) throws Exception {
        this.status = error;

        assertTrue(connect().isConnected());
        assertEquals(1, this.validations.size());
    }

    /** USER_SESSION_DELETED and NETWORK_SESSION_EXPIRED; the first is accepted without a signature. */
    @ParameterizedTest
    @ValueSource(ints = { 0xC0000203, 0xC000035C })
    @DisplayName("an error that says the session is gone is not mistaken for a server without this request")
    void lostSessionIsNotTolerated(final int error) throws Exception {
        this.status = error;

        final SmbException e = assertThrows(SmbException.class, this::connect);
        assertEquals(error, e.getNtStatus());
    }

    @Test
    @DisplayName("no reply at all fails the tree connect")
    void missingReplyFails() throws Exception {
        final SmbException failure = new SmbException("Transport is disconnected", new TransportException("gone"));
        doAnswer(invocation -> {
            final Smb2IoctlRequest request = invocation.getArgument(0);
            request.initResponse(this.context);
            throw failure;
        }).when(this.session).send(any(), any(), anySet());

        assertEquals(failure, assertThrows(SmbException.class, this::connect));
    }

    @Test
    @DisplayName("a reply whose signature does not verify ends the connection")
    void badSignatureIsRefused() throws Exception {
        doThrow(new SMBSignatureValidationException("bad signature")).when(this.session).send(any(), any(), anySet());

        assertRefused();
    }

    /** The tree connect succeeds but the request chained to it fails; the tree is then set up in the error path. */
    private void chainedRequestFails() throws Exception {
        when(this.session.send(any(), any())).thenAnswer(invocation -> {
            final Smb2TreeConnectRequest request = invocation.getArgument(0);
            final Smb2TreeConnectResponse response = request.initResponse(this.context);
            final ByteBuffer message = header(64 + 16, 0x03, STATUS_SUCCESS);
            message.putInt(36, 1); // TreeId
            message.putShort(64, (short) 16);
            message.put(66, (byte) 1); // disk share
            response.setReadSize(message.capacity());
            response.decode(message.array(), 0);
            throw new SmbException(STATUS_OBJECT_NAME_NOT_FOUND, null);
        });
    }

    @Test
    @DisplayName("a failed validation is reported even when the request chained to the tree connect failed too")
    void validationFailureIsNotHiddenByChainedFailure() throws Exception {
        chainedRequestFails();
        this.status = STATUS_ACCESS_DENIED;

        final Exception e = assertThrows(Exception.class, this::connect);
        assertInstanceOf(SMBProtocolDowngradeException.class, e);
    }

    @Test
    @DisplayName("the failure of the chained request is reported when the validation passes")
    void chainedFailureIsReported() throws Exception {
        chainedRequestFails();

        final SmbException e = assertThrows(SmbException.class, this::connect);
        assertEquals(STATUS_OBJECT_NAME_NOT_FOUND, e.getNtStatus());
        assertEquals(1, this.validations.size());
    }
}
