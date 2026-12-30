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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.internal.smb1.com.ServerData;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComNegotiateResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComSessionSetupAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComSessionSetupAndXResponse;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateResponse;
import org.codelibs.jcifs.smb.internal.smb2.session.Smb2SessionSetupRequest;
import org.codelibs.jcifs.smb.internal.smb2.session.Smb2SessionSetupResponse;
import org.codelibs.jcifs.smb.ntlmssp.NtlmFlags;
import org.codelibs.jcifs.smb.ntlmssp.Type2Message;
import org.codelibs.jcifs.smb.spnego.NegTokenTarg;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * NTLMSSP inside SPNEGO, where the server ends the exchange with success and no security token at all instead of a
 * NegTokenTarg saying that it accepted.
 */
class SpnegoEmptyFinalTokenSessionSetupTest {

    private static final int SUCCESS = NtStatus.NT_STATUS_SUCCESS;
    private static final int MORE = NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED;
    private static final byte[] EMPTY = new byte[0];
    private static final long SESSION_ID = 42;

    private CIFSContext context;
    private SmbTransportImpl transport;

    private void setup(final String enforceIntegrity) throws Exception {
        final Properties properties = new Properties();
        properties.setProperty("jcifs.client.enforceSpnegoIntegrity", enforceIntegrity);
        this.context = new BaseContext(new PropertyConfiguration(properties))
                .withCredentials(new NtlmPasswordAuthenticator("domain", "alice", "secret"));
        this.transport = mock(SmbTransportImpl.class);
        when(this.transport.acquire()).thenReturn(this.transport);
        when(this.transport.unwrap(any())).thenReturn(this.transport);
        when(this.transport.getContext()).thenReturn(this.context);
    }

    private SmbSessionImpl session() {
        return new SmbSessionImpl(this.context, "server", "", this.transport);
    }

    private byte[] challenge() throws Exception {
        return challenge(NegTokenTarg.ACCEPT_INCOMPLETE);
    }

    private byte[] challenge(final int result) throws Exception {
        final int flags = NtlmFlags.NTLMSSP_NEGOTIATE_UNICODE | NtlmFlags.NTLMSSP_NEGOTIATE_SIGN
                | NtlmFlags.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY | NtlmFlags.NTLMSSP_NEGOTIATE_KEY_EXCH
                | NtlmFlags.NTLMSSP_NEGOTIATE_128 | NtlmFlags.NTLMSSP_NEGOTIATE_TARGET_INFO;
        final Type2Message type2 = new Type2Message(this.context, flags, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, "SERVER");
        type2.setTargetInformation(new byte[4]);
        return new NegTokenTarg(result, NtlmContext.NTLMSSP_OID, type2.toByteArray(), null).toByteArray();
    }

    private static byte[] acceptCompleted() {
        return new NegTokenTarg(NegTokenTarg.ACCEPT_COMPLETED, null, null, null).toByteArray();
    }

    private static Smb2SessionSetupResponse smb2Reply(final int status, final byte[] blob) {
        final Smb2SessionSetupResponse response = mock(Smb2SessionSetupResponse.class);
        when(response.getStatus()).thenReturn(status);
        when(response.getBlob()).thenReturn(blob);
        when(response.getSessionId()).thenReturn(SESSION_ID);
        return response;
    }

    private void smb2Server(final Deque<Smb2SessionSetupResponse> replies) throws Exception {
        final Smb2NegotiateResponse negotiated = mock(Smb2NegotiateResponse.class);
        when(negotiated.getSecurityBlob()).thenReturn(EMPTY);
        when(negotiated.getSelectedDialect()).thenReturn(DialectVersion.SMB210);
        when(this.transport.isSMB2()).thenReturn(true);
        when(this.transport.getNegotiateResponse()).thenReturn(negotiated);
        doAnswer(invocation -> replies.remove()).when(this.transport).send(any(Smb2SessionSetupRequest.class), isNull(), any());
    }

    @Test
    @DisplayName("SMB2 logon completes when success comes without a token")
    void smb2Logon() throws Exception {
        setup("false");
        final Deque<Smb2SessionSetupResponse> replies = new ArrayDeque<>();
        replies.add(smb2Reply(MORE, challenge()));
        replies.add(smb2Reply(SUCCESS, EMPTY));
        smb2Server(replies);
        final SmbSessionImpl session = session();

        assertDoesNotThrow(() -> session.sessionSetup(null, null));

        verify(this.transport).registerSessionId(SESSION_ID, session);
    }

    @Test
    @DisplayName("SMB2 re-authentication completes when success comes without a token")
    void smb2Reauthentication() throws Exception {
        setup("false");
        final Deque<Smb2SessionSetupResponse> replies = new ArrayDeque<>();
        replies.add(smb2Reply(MORE, challenge()));
        replies.add(smb2Reply(SUCCESS, acceptCompleted()));
        replies.add(smb2Reply(MORE, challenge()));
        replies.add(smb2Reply(SUCCESS, EMPTY));
        smb2Server(replies);
        final SmbSessionImpl session = session();
        session.sessionSetup(null, null);

        assertDoesNotThrow(() -> session.reauthenticate());
    }

    @ParameterizedTest
    @DisplayName("SMB2 logon is refused when the server did not report success, or a mechanism list MIC is required")
    @CsvSource({ "false, false", "true, true" })
    void smb2Refused(final String enforceIntegrity, final boolean success) throws Exception {
        setup(enforceIntegrity);
        final Deque<Smb2SessionSetupResponse> replies = new ArrayDeque<>();
        replies.add(smb2Reply(MORE, challenge()));
        replies.add(smb2Reply(success ? SUCCESS : MORE, EMPTY));
        smb2Server(replies);
        final SmbSessionImpl session = session();

        assertThrows(SmbException.class, () -> session.sessionSetup(null, null));
    }

    @Test
    @DisplayName("SMB2 logon is refused when the server asked for a mechanism list MIC and then sent no token")
    void smb2RefusedAfterRequestMic() throws Exception {
        setup("false");
        final Deque<Smb2SessionSetupResponse> replies = new ArrayDeque<>();
        replies.add(smb2Reply(MORE, challenge(NegTokenTarg.REQUEST_MIC)));
        replies.add(smb2Reply(SUCCESS, EMPTY));
        smb2Server(replies);
        final SmbSessionImpl session = session();

        assertThrows(SmbException.class, () -> session.sessionSetup(null, null));
    }

    @Test
    @DisplayName("a final token that comes with success is still verified")
    void smb2RefusedWhenFinalTokenHasWrongMic() throws Exception {
        setup("false");
        final Deque<Smb2SessionSetupResponse> replies = new ArrayDeque<>();
        replies.add(smb2Reply(MORE, challenge()));
        replies.add(smb2Reply(SUCCESS, new NegTokenTarg(NegTokenTarg.ACCEPT_COMPLETED, null, null, new byte[16]).toByteArray()));
        smb2Server(replies);
        final SmbSessionImpl session = session();

        final CIFSException e = assertThrows(CIFSException.class, () -> session.sessionSetup(null, null));

        assertTrue(e.getMessage().contains("mechanismListMIC"), e.getMessage());
    }

    private static void set(final Object target, final Class<?> type, final String name, final Object value) throws Exception {
        final Field field = type.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    @Test
    @DisplayName("SMB1 logon completes when success comes without a token")
    void smb1Logon() throws Exception {
        setup("false");
        final SmbComNegotiateResponse negotiated = mock(SmbComNegotiateResponse.class);
        final ServerData server = new ServerData();
        server.security = SmbConstants.SECURITY_USER;
        when(negotiated.getServerData()).thenReturn(server);
        when(this.transport.getNegotiateResponse()).thenReturn(negotiated);
        when(this.transport.hasCapability(SmbConstants.CAP_EXTENDED_SECURITY)).thenReturn(true);
        final Deque<byte[]> blobs = new ArrayDeque<>();
        blobs.add(challenge());
        blobs.add(EMPTY);
        doAnswer(invocation -> {
            final SmbComSessionSetupAndXResponse response = invocation.getArgument(1);
            final byte[] blob = blobs.remove();
            set(response, SmbComSessionSetupAndXResponse.class, "blob", blob);
            set(response, org.codelibs.jcifs.smb.internal.smb1.ServerMessageBlock.class, "errorCode", blobs.isEmpty() ? SUCCESS : MORE);
            return response;
        }).when(this.transport).send(any(SmbComSessionSetupAndX.class), any(SmbComSessionSetupAndXResponse.class));
        final SmbSessionImpl session = session();

        assertDoesNotThrow(() -> session.sessionSetup(null, null));
    }
}
