package org.codelibs.jcifs.smb.impl;

import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.ParameterizedTest;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComNTCreateAndXResponse;
import org.codelibs.jcifs.smb.util.transport.TransportException;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2FindFirst2Response;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2FindFirst2;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlock;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import java.util.Set;
import java.util.Properties;
import java.util.EnumSet;
import java.lang.reflect.Method;
import java.lang.reflect.InvocationTargetException;
import java.io.IOException;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.ArgumentMatchers.any;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.Socket;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.SmbTransport;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.SMBSigningDigest;
import org.codelibs.jcifs.smb.internal.SmbNegotiationResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.ServerData;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComNegotiateResponse;
import org.codelibs.jcifs.smb.internal.smb1.SMB1SigningDigest;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndXResponse;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2Request;
import org.codelibs.jcifs.smb.internal.smb2.Smb2Constants;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EncryptionContext;
import org.codelibs.jcifs.smb.internal.smb2.Smb2SigningDigest;
import org.codelibs.jcifs.smb.internal.smb2.create.Smb2CloseRequest;
import org.codelibs.jcifs.smb.internal.smb2.create.Smb2CreateRequest;
import org.codelibs.jcifs.smb.internal.smb2.info.Smb2QueryDirectoryRequest;
import org.codelibs.jcifs.smb.internal.smb2.info.Smb2QueryInfoRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2ReadResponse;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteRequest;
import org.codelibs.jcifs.smb.internal.smb2.nego.EncryptionNegotiateContext;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateResponse;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.codelibs.jcifs.smb.util.Encdec;
import org.codelibs.jcifs.smb.util.transport.Request;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SmbTransportImplTest {

    @Mock
    private CIFSContext ctx;
    @Mock
    private Configuration cfg;
    @Mock
    private Address address;

    private SmbTransportImpl transport;

    @BeforeEach
    void setUp() throws Exception {
        when(ctx.getConfig()).thenReturn(cfg);
        when(cfg.isSigningEnforced()).thenReturn(false);
        when(cfg.getSessionTimeout()).thenReturn(30_000);
        when(cfg.getResponseTimeout()).thenReturn(5_000);
        when(address.getHostAddress()).thenReturn("127.0.0.1");
        when(address.getHostName()).thenReturn("localhost");

        // Create the transport with safe defaults (no real sockets)
        transport = new SmbTransportImpl(ctx, address, 445, null, 0, false);

        // Reset MID to a known starting point for deterministic behavior
        setField(transport, "mid", new AtomicLong());
    }

    // Utility: reflectively set a private/protected field (searches up the hierarchy)
    private static void setField(Object target, String name, Object value) {
        try {
            Field f = findField(target.getClass(), name);
            f.setAccessible(true);
            f.set(target, value);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // Utility: reflectively get a private/protected field (searches up the hierarchy)
    private static Object getField(Object target, String name) {
        try {
            Field f = findField(target.getClass(), name);
            f.setAccessible(true);
            return f.get(target);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // Helper: find field in class hierarchy
    private static Field findField(Class<?> clazz, String name) throws NoSuchFieldException {
        Class<?> current = clazz;
        while (current != null) {
            try {
                return current.getDeclaredField(name);
            } catch (NoSuchFieldException e) {
                current = current.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name);
    }

    private SmbTransportImpl compoundPeer(final DialectVersion dialect) {
        when(cfg.getMaximumBufferSize()).thenReturn(65536);
        when(cfg.isAllowCompound(any())).thenReturn(true);
        final Smb2NegotiateResponse negotiated = mock(Smb2NegotiateResponse.class);
        when(negotiated.getSelectedDialect()).thenReturn(dialect);
        final SmbTransportImpl peer = spy(transport);
        setField(peer, "smb2", true);
        setField(peer, "negotiated", negotiated);
        setField(peer, "credits", new java.util.concurrent.Semaphore(3));
        doReturn(false).when(peer).isDisconnected();
        return peer;
    }

    @ParameterizedTest
    @ValueSource(classes = { SmbSymlinkException.class, DfsReferral.class })
    void redirectedOpenRetainsTheUnsentDirectoryQuery(final Class<? extends SmbException> redirect) throws Exception {
        final SmbTransportImpl peer = compoundPeer(DialectVersion.SMB202);
        final Smb2CreateRequest create = new Smb2CreateRequest(cfg, "link");
        final Smb2QueryDirectoryRequest query = new Smb2QueryDirectoryRequest(cfg);
        create.chain(query);
        final Smb2SigningDigest digest = mock(Smb2SigningDigest.class);
        create.setDigest(digest);
        doAnswer(invocation -> {
            final ServerMessageBlock2Request<?> head = invocation.getArgument(0);
            assertNull(head.getNext());
            head.getResponse().received();
            return null;
        }).when(peer).doSend(any(Request.class));
        doThrow(redirect).doCallRealMethod().when(peer).checkStatus2(any(), any());

        assertThrows(redirect, () -> peer.sendrecv(create, null, Set.of()));
        assertSame(query, create.getNext());
        assertFalse(query.getResponse().isReceived());
        create.reset();
        create.setPath("target");
        create.setDigest(digest);
        peer.sendrecv(create, null, Set.of());
        verify(peer).doSend(query);
        assertTrue(query.getResponse().isReceived());
    }

    @ParameterizedTest
    @CsvSource({ "SMB202, true, 3", "SMB202, false, 1", "SMB210, true, 1", "SMB311, true, 1" })
    void onlySignedSmb202SplitsRelatedCommands(final DialectVersion dialect, final boolean signed, final int sends) throws Exception {
        final SmbTransportImpl peer = compoundPeer(dialect);
        final Smb2CreateRequest create = new Smb2CreateRequest(cfg, "file");
        final Smb2QueryInfoRequest query = new Smb2QueryInfoRequest(cfg);
        final Smb2CloseRequest close = new Smb2CloseRequest(cfg, "file");
        create.chain(query);
        query.chain(close);
        final Smb2SigningDigest digest = signed ? new Smb2SigningDigest(new byte[16], dialect.getDialect(), new byte[64]) : null;
        create.setDigest(digest);
        doAnswer(invocation -> {
            final ServerMessageBlock2Request<?> head = invocation.getArgument(0);
            head.encode(new byte[4096], 0);
            for (ServerMessageBlock2Request<?> part = head; part != null; part = part.getNext()) {
                assertSame(digest, part.getDigest());
                assertSame(digest, part.getResponse().getDigest());
                if (part == create) {
                    create.getResponse().getFileId()[0] = 42;
                } else if (sends == 3) {
                    assertArrayEquals(create.getResponse().getFileId(), (byte[]) getField(part, "fileId"));
                }
                part.getResponse().received();
            }
            return null;
        }).when(peer).doSend(any(Request.class));

        peer.sendrecv(create, null, Set.of());
        verify(peer, times(sends)).doSend(any(Request.class));
        assertTrue(close.getResponse().isReceived());
    }

    @ParameterizedTest(name = "end of stream={0}")
    @ValueSource(booleans = { true, false })
    @DisplayName("a transaction the receiver gave up on closes the connection before it fails")
    void failedTransactionClosesTheConnectionFirst(final boolean endOfStream) throws Exception {
        final CIFSContext context = new BaseContext(new PropertyConfiguration(new Properties()));
        final SmbTransportImpl spied = spy(new SmbTransportImpl(context, address, 445, null, 0, false));
        final Trans2FindFirst2 request = new Trans2FindFirst2(context.getConfig(), "\\", "*", 0x16, 200, 4096);
        // normally taken from the negotiation; without it the request would be split into fragments
        request.setMaxBufferSize(context.getConfig().getMaximumBufferSize());
        final Trans2FindFirst2Response response = new Trans2FindFirst2Response(context.getConfig());
        // the receiver marks the response while the transport still looks connected
        doAnswer(invocation -> {
            if (endOfStream) {
                response.error();
            } else {
                response.exception(new IOException("bad reply"));
            }
            return null;
        }).when(spied).doSend0(any());
        doReturn(true).when(spied).disconnect(true);

        final Method send = SmbTransportImpl.class.getDeclaredMethod("sendComTransaction", CommonServerMessageBlockRequest.class,
                CommonServerMessageBlock.class, Set.class);
        send.setAccessible(true);
        final InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
                () -> send.invoke(spied, request, response, EnumSet.noneOf(RequestParam.class)));

        assertInstanceOf(TransportException.class, thrown.getCause());
        verify(spied).disconnect(true);
        // whatever the receiver still has of it must not be written into an array of the caller
        assertEquals(Boolean.TRUE, getField(response, "abandoned"));
    }

    @Test
    @DisplayName("getResponseTimeout returns override for SMB requests")
    void getResponseTimeout_override() {
        // Arrange
        CommonServerMessageBlockRequest req = mock(CommonServerMessageBlockRequest.class);
        when(req.getOverrideTimeout()).thenReturn(1234);

        // Act
        int timeout = transport.getResponseTimeout(req);

        // Assert
        assertEquals(1234, timeout);
    }

    @Test
    @DisplayName("getResponseTimeout falls back to config for non-SMB requests")
    void getResponseTimeout_default() {
        // Arrange
        Request req = mock(Request.class);
        when(cfg.getResponseTimeout()).thenReturn(2222);

        // Act & Assert
        assertEquals(2222, transport.getResponseTimeout(req));
    }

    @Test
    @DisplayName("Basic getters: address, hostName, inflight, sessions")
    void basicGetters() {
        assertEquals(address, transport.getRemoteAddress());
        assertNull(transport.getRemoteHostName(), "tconHostName starts null");
        assertEquals(0, transport.getInflightRequests());
        assertEquals(0, transport.getNumSessions());
    }

    @Test
    @DisplayName("isDisconnected / isFailed reflect socket and state")
    void connectionStateChecks() throws Exception {
        // Arrange: simulate connected state and open socket
        setField(transport, "state", 3); // connected
        Socket s = mock(Socket.class);
        when(s.isClosed()).thenReturn(false);
        setField(transport, "socket", s);

        // Act & Assert
        assertFalse(transport.isDisconnected());
        assertFalse(transport.isFailed());

        // Close socket -> both should be true
        when(s.isClosed()).thenReturn(true);
        assertTrue(transport.isDisconnected());
        assertTrue(transport.isFailed());
    }

    @Test
    @DisplayName("a decoded response is provisional until connect accepts it")
    void pendingUntilConnected() {
        setField(transport, "negotiated", mock(SmbNegotiationResponse.class));
        setField(transport, "state", 1);
        assertTrue(transport.isConnectionPending());
        setField(transport, "state", 0); // timed out
        assertTrue(transport.isConnectionPending());
        setField(transport, "state", 3);
        assertFalse(transport.isConnectionPending());
    }

    @Test
    @DisplayName("capability query delegates to negotiation state")
    void hasCapability_delegates() throws Exception {
        // Arrange
        setField(transport, "state", 3);
        SmbNegotiationResponse nego = mock(SmbNegotiationResponse.class);
        setField(transport, "negotiated", nego);
        when(nego.haveCapabilitiy(SmbConstants.CAP_DFS)).thenReturn(true);

        // Act & Assert
        assertTrue(transport.hasCapability(SmbConstants.CAP_DFS));
        verify(nego, times(1)).haveCapabilitiy(SmbConstants.CAP_DFS);
    }

    @Test
    @DisplayName("SMB version detection via flag or response type")
    void isSMB2_variants() throws Exception {
        setField(transport, "state", 3);
        // 1) smb2 flag set
        setField(transport, "smb2", true);
        assertTrue(transport.isSMB2());

        // 2) smb2 false but negotiated is SMB2 response
        setField(transport, "smb2", false);
        Smb2NegotiateResponse smb2 = new Smb2NegotiateResponse(cfg);
        setField(transport, "negotiated", smb2);
        assertTrue(transport.isSMB2());

        // 3) SMB1 negotiation
        SmbComNegotiateResponse smb1 = new SmbComNegotiateResponse(ctx);
        setField(transport, "negotiated", smb1);
        assertFalse(transport.isSMB2());
    }

    @Test
    @DisplayName("Digest setter/getter roundtrip")
    void digestRoundtrip() {
        SMBSigningDigest dg = mock(SMBSigningDigest.class);
        transport.setDigest(dg);
        assertSame(dg, transport.getDigest());
    }

    @Test
    @DisplayName("Context accessor returns constructor-provided context")
    void contextAccessor() {
        assertSame(ctx, transport.getContext());
    }

    @Test
    @DisplayName("acquire returns same instance")
    void acquireReturnsSameInstance() {
        SmbTransportImpl acquired = transport.acquire();
        assertSame(transport, acquired);
        transport.close(); // release once
    }

    @Test
    @DisplayName("Server encryption key is returned for SMB1 negotiation only")
    void serverEncryptionKey() {
        // No negotiation yet -> null
        assertNull(transport.getServerEncryptionKey());

        // SMB1 negotiation with server data
        setField(transport, "state", 3);
        SmbComNegotiateResponse smb1 = new SmbComNegotiateResponse(ctx);
        ServerData sd = smb1.getServerData();
        sd.encryptionKey = new byte[] { 1, 2, 3 };
        setField(transport, "negotiated", smb1);
        assertArrayEquals(new byte[] { 1, 2, 3 }, transport.getServerEncryptionKey());

        // SMB2 negotiation never exposes key via this API
        setField(transport, "negotiated", new Smb2NegotiateResponse(cfg));
        assertNull(transport.getServerEncryptionKey());
    }

    @Test
    @DisplayName("Signing enforced/optional adhere to flags and negotiation")
    void signingModes() throws Exception {
        // Enforced via constructor flag -> optional false, enforced true regardless of negotiation
        SmbTransportImpl enforced = new SmbTransportImpl(ctx, address, 445, null, 0, true);
        assertFalse(enforced.isSigningOptional());
        assertTrue(enforced.isSigningEnforced());

        // Negotiated required -> enforced true; negotiated enabled-only -> optional true
        setField(transport, "state", 3);
        SmbNegotiationResponse nego = mock(SmbNegotiationResponse.class);
        setField(transport, "negotiated", nego);
        when(nego.isSigningNegotiated()).thenReturn(true);
        when(nego.isSigningRequired()).thenReturn(false).thenReturn(true);

        assertTrue(transport.isSigningOptional());
        assertTrue(transport.isSigningEnforced());
    }

    @Test
    @DisplayName("unwrap returns this for compatible types and throws otherwise")
    void unwrapBehavior() {
        // Happy paths
        SmbTransport asIface = transport.unwrap(SmbTransport.class);
        assertSame(transport, asIface);
        SmbTransportInternal asInternal = transport.unwrap(SmbTransportInternal.class);
        assertSame(transport, asInternal);

        // Invalid type should throw
        class OtherTransport implements SmbTransport {
            @Override
            public String getRemoteHostName() {
                return "test";
            }

            @Override
            public Address getRemoteAddress() {
                return mock(Address.class);
            }

            @Override
            public CIFSContext getContext() {
                return mock(CIFSContext.class);
            }

            @Override
            public <T extends SmbTransport> T unwrap(Class<T> type) {
                if (type.isInstance(this)) {
                    return type.cast(this);
                }
                throw new ClassCastException("Cannot unwrap to " + type.getName());
            }

            @Override
            public void close() {
                // no-op for test
            }
        }
        assertThrows(ClassCastException.class, () -> transport.unwrap(OtherTransport.class));
    }

    @Test
    @DisplayName("getSmbSession creates and then reuses matching session")
    void getSmbSession_createAndReuse() {
        // Arrange: minimal credentials chain so SmbSessionImpl constructor succeeds
        CredentialsInternal creds = mock(CredentialsInternal.class);
        when(ctx.getCredentials()).thenReturn(creds);
        when(creds.unwrap(CredentialsInternal.class)).thenReturn(creds);
        when(creds.clone()).thenReturn(creds);

        assertEquals(0, transport.getNumSessions());

        // Act: create new session (happy path)
        SmbSessionImpl s1 = transport.getSmbSession(ctx);
        assertNotNull(s1);
        assertEquals(1, transport.getNumSessions());
        s1.close();

        // Act: request again with same context -> reuse existing
        SmbSessionImpl s2 = transport.getSmbSession(ctx);
        assertNotNull(s2);
        assertEquals(1, transport.getNumSessions(), "Should reuse existing session");
        s2.close();
    }

    @Test
    @DisplayName("DFS referrals: invalid double-slash prefix triggers exception")
    void dfsReferrals_invalidPath() {
        CIFSException ex = assertThrows(CIFSException.class, () -> transport.getDfsReferrals(ctx, "\\\\server\\share", null, null, 1));
        assertTrue(ex.getMessage().contains("double slash"));
    }

    @Nested
    @MockitoSettings(strictness = Strictness.LENIENT)
    class PreauthHashAndEncryption {
        @Test
        @DisplayName("calculatePreauthHash rejects non-SMB2 or missing negotiation")
        void preauthHash_rejectsWhenUnsupported() {
            // Not SMB2
            assertThrows(SmbUnsupportedOperationException.class, () -> transport.calculatePreauthHash(new byte[] { 1 }, 0, 1, null));

            // SMB2 flag set but no negotiation
            setField(transport, "smb2", true);
            assertThrows(SmbUnsupportedOperationException.class, () -> transport.calculatePreauthHash(new byte[] { 1 }, 0, 1, null));
        }

        @Test
        @DisplayName("calculatePreauthHash rejects dialects before SMB 3.1.1")
        void preauthHash_rejectsOldDialect() {
            setField(transport, "smb2", true);
            Smb2NegotiateResponse nego = new Smb2NegotiateResponse(cfg);
            // selectedDialect: SMB300
            setField(nego, "selectedDialect", DialectVersion.SMB300);
            setField(transport, "negotiated", nego);
            assertThrows(SmbUnsupportedOperationException.class, () -> transport.calculatePreauthHash(new byte[] { 1, 2, 3 }, 0, 3, null));
        }

        @Test
        @DisplayName("calculatePreauthHash computes SHA-512 chain for SMB 3.1.1")
        void preauthHash_happyPath() throws Exception {
            setField(transport, "smb2", true);
            Smb2NegotiateResponse nego = new Smb2NegotiateResponse(cfg);
            setField(nego, "selectedDialect", DialectVersion.SMB311);
            setField(nego, "selectedPreauthHash", 1); // 1 => SHA-512
            setField(transport, "negotiated", nego);

            byte[] input = new byte[] { 10, 20, 30, 40 };
            byte[] hash1 = transport.calculatePreauthHash(input, 0, input.length, null);
            assertNotNull(hash1);
            assertEquals(64, hash1.length, "SHA-512 size");

            byte[] hash2 = transport.calculatePreauthHash(new byte[] { 50 }, 0, 1, hash1);
            assertNotNull(hash2);
            assertEquals(64, hash2.length);
            assertNotEquals(new String(hash1), new String(hash2), "Chained hash should differ");
        }

        @Test
        @DisplayName("createEncryptionContext rejects when SMB2/3 not negotiated")
        void createEncryptionContext_rejects_noNegotiation() {
            assertThrows(SmbUnsupportedOperationException.class, () -> transport.createEncryptionContext(new byte[] { 1 }, null));
        }

        @Test
        @DisplayName("createEncryptionContext rejects pre-SMB3 dialect")
        void createEncryptionContext_rejects_oldDialect() throws Exception {
            setField(transport, "smb2", true);
            Smb2NegotiateResponse nego = new Smb2NegotiateResponse(cfg);
            setField(nego, "selectedDialect", DialectVersion.SMB210);
            setField(transport, "negotiated", nego);
            assertThrows(SmbUnsupportedOperationException.class, () -> transport.createEncryptionContext(new byte[] { 1, 2, 3, 4 }, null));
        }

        @Test
        @DisplayName("createEncryptionContext selects AES-CCM for SMB 3.0 and AES-GCM for SMB 3.1.1")
        void createEncryptionContext_happyDialects() throws Exception {
            byte[] sessionKey = new byte[16];
            byte[] preauth = new byte[16];

            // SMB 3.0 -> AES-128-CCM
            setField(transport, "smb2", true);
            Smb2NegotiateResponse smb300 = new Smb2NegotiateResponse(cfg);
            setField(smb300, "selectedDialect", DialectVersion.SMB300);
            setField(transport, "negotiated", smb300);
            Smb2EncryptionContext ccm = transport.createEncryptionContext(sessionKey, preauth);
            assertEquals(EncryptionNegotiateContext.CIPHER_AES128_CCM, ccm.getCipherId());
            assertEquals(DialectVersion.SMB300, ccm.getDialect());

            // SMB 3.1.1 with no encryption capabilities context in the response -> AES-128-CCM
            // (MS-SMB2 3.2.5.2). In practice the negotiate would have been rejected before reaching here.
            Smb2NegotiateResponse smb311 = new Smb2NegotiateResponse(cfg);
            setField(smb311, "selectedDialect", DialectVersion.SMB311);
            setField(smb311, "selectedCipher", -1);
            setField(transport, "negotiated", smb311);
            Smb2EncryptionContext defaulted = transport.createEncryptionContext(sessionKey, preauth);
            assertEquals(EncryptionNegotiateContext.CIPHER_AES128_CCM, defaulted.getCipherId());
            assertEquals(DialectVersion.SMB311, defaulted.getDialect());

            // SMB 3.1.1 with AES-128-GCM negotiated
            Smb2NegotiateResponse smb311gcm = new Smb2NegotiateResponse(cfg);
            setField(smb311gcm, "selectedDialect", DialectVersion.SMB311);
            setField(smb311gcm, "selectedCipher", EncryptionNegotiateContext.CIPHER_AES128_GCM);
            setField(transport, "negotiated", smb311gcm);
            Smb2EncryptionContext gcm = transport.createEncryptionContext(sessionKey, preauth);
            assertEquals(EncryptionNegotiateContext.CIPHER_AES128_GCM, gcm.getCipherId());
            assertEquals(DialectVersion.SMB311, gcm.getDialect());
        }

        @Test
        @DisplayName("createEncryptionContext derives 32-byte keys when an AES-256 cipher was negotiated")
        void createEncryptionContext_aes256DerivesLongerKeys() throws Exception {
            byte[] sessionKey = new byte[16];
            byte[] preauth = new byte[16];
            setField(transport, "smb2", true);

            // This is the join between negotiation and key derivation, and the place an abandoned attempt at
            // AES-256 (ad815cf on origin/experimental) went wrong: it negotiated the cipher but never widened the
            // KDF, so the 32-byte guard rejected the 16-byte key on every AES-256 session. The context now
            // validates key length in its constructor, so a short key here throws rather than quietly encrypting
            // as AES-128 - which means this test fails loudly if the two halves are ever wired up inconsistently.
            for (int cipher : new int[] { EncryptionNegotiateContext.CIPHER_AES256_GCM, EncryptionNegotiateContext.CIPHER_AES256_CCM }) {
                Smb2NegotiateResponse nego = new Smb2NegotiateResponse(cfg);
                setField(nego, "selectedDialect", DialectVersion.SMB311);
                setField(nego, "selectedCipher", cipher);
                setField(transport, "negotiated", nego);

                Smb2EncryptionContext ctxt = transport.createEncryptionContext(sessionKey, preauth);
                assertEquals(cipher, ctxt.getCipherId());
                assertEquals(32, Smb2EncryptionContext.keyLength(cipher), "an AES-256 cipher requires a 32-byte key");
            }

            // And the AES-128 ciphers must not have grown: the same derivation serves both, so widening it
            // wholesale would change keys that already work against real servers.
            assertEquals(16, Smb2EncryptionContext.keyLength(EncryptionNegotiateContext.CIPHER_AES128_GCM));
            assertEquals(16, Smb2EncryptionContext.keyLength(EncryptionNegotiateContext.CIPHER_AES128_CCM));
        }
    }

    @Test
    @DisplayName("getRequestSecurityMode honors enforced and server-required flags")
    void requestSecurityMode() {
        // Not enforced, server does not require -> enabled only
        Smb2NegotiateResponse first = mock(Smb2NegotiateResponse.class);
        when(first.isSigningRequired()).thenReturn(false);
        assertEquals(Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED, transport.getRequestSecurityMode(first));

        // Enforced -> required+enabled
        SmbTransportImpl enforced = new SmbTransportImpl(ctx, address, 445, null, 0, true);
        assertEquals(Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED | Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED,
                enforced.getRequestSecurityMode(first));

        // Server indicates required -> required+enabled
        Smb2NegotiateResponse firstReq = mock(Smb2NegotiateResponse.class);
        when(firstReq.isSigningRequired()).thenReturn(true);
        assertEquals(Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED | Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED,
                transport.getRequestSecurityMode(firstReq));
    }

    @Test
    @DisplayName("toString contains key fields without throwing")
    void toStringContainsInfo() {
        String s = transport.toString();
        assertNotNull(s);
        assertTrue(s.contains("state="));
        assertTrue(s.contains(":445"));
    }

    @Test
    void transfersLargerThanThePoolUseTemporaryBuffers() throws Exception {
        final int size = 2 * 1024 * 1024;
        final Smb2NegotiateResponse negotiated = mock(Smb2NegotiateResponse.class);
        when(negotiated.getSendBufferSize()).thenReturn(size);
        when(negotiated.getReceiveBufferSize()).thenReturn(size);
        when(cfg.getMaximumBufferSize()).thenReturn(0x101000);
        when(ctx.getBufferCache()).thenReturn(new BufferCacheImpl(1, 0x101000));
        setField(transport, "smb2", true);
        setField(transport, "negotiated", negotiated);
        final ByteArrayOutputStream output = new ByteArrayOutputStream();
        setField(transport, "out", output);
        final Smb2WriteRequest write = new Smb2WriteRequest(cfg, new byte[16]);
        write.setData(new byte[size], 0, size);
        transport.doSend(write);
        assertEquals(4 + write.size(), output.size());
        assertEquals(write.size(), Encdec.dec_uint32be(output.toByteArray(), 0));

        final byte[] frame = new byte[4 + Smb2ReadResponse.OVERHEAD + size];
        Encdec.enc_uint32be(frame.length - 4, frame, 0);
        frame[4] = (byte) 0xFE;
        frame[5] = 'S';
        frame[6] = 'M';
        frame[7] = 'B';
        SMBUtil.writeInt2(64, frame, 8);
        SMBUtil.writeInt2(8, frame, 16);
        SMBUtil.writeInt4(1, frame, 20);
        SMBUtil.writeInt2(17, frame, 68);
        frame[70] = Smb2ReadResponse.OVERHEAD;
        SMBUtil.writeInt4(size, frame, 72);
        frame[frame.length - 1] = 42;
        setField(transport, "in", new ByteArrayInputStream(frame));
        final byte[] read = new byte[size];
        final Smb2ReadResponse response = new Smb2ReadResponse(cfg, read, 0);
        assertEquals(0L, transport.peekKey());
        transport.doRecv(response);
        assertEquals(size, response.getDataLength());
        assertEquals(42, read[size - 1]);
        assertEquals(cfg.getMaximumBufferSize(), ctx.getBufferCache().getBuffer().length);
    }

    @Test
    @DisplayName("an SMB2 reply the connection ends in the middle of is not taken for the whole of it")
    void cutOffSmb2ReplyIsAnError() throws Exception {
        setField(transport, "negotiated", mock(SmbNegotiationResponse.class));
        when(cfg.getMaximumBufferSize()).thenReturn(0x10000);
        when(ctx.getBufferCache()).thenReturn(new BufferCacheImpl(1, 0x10000));
        setField(transport, "smb2", true);
        final byte[] frame = new byte[4 + Smb2ReadResponse.OVERHEAD + 100];
        Encdec.enc_uint32be(frame.length - 4, frame, 0);
        frame[4] = (byte) 0xFE;
        frame[5] = 'S';
        frame[6] = 'M';
        frame[7] = 'B';
        SMBUtil.writeInt2(64, frame, 8);
        SMBUtil.writeInt2(8, frame, 16);
        SMBUtil.writeInt4(1, frame, 20);
        SMBUtil.writeInt2(17, frame, 68);
        frame[70] = Smb2ReadResponse.OVERHEAD;
        SMBUtil.writeInt4(100, frame, 72);
        setField(transport, "in", new ByteArrayInputStream(Arrays.copyOf(frame, frame.length - 50)));
        final Smb2ReadResponse response = new Smb2ReadResponse(cfg, new byte[100], 0);
        assertEquals(0L, transport.peekKey());

        assertThrows(EOFException.class, () -> transport.doRecv(response));
    }

    @Test
    @DisplayName("an SMB1 read the connection ends in the middle of is not reported as read")
    void cutOffSmb1ReadIsAnError() throws Exception {
        setField(transport, "negotiated", mock(SmbNegotiationResponse.class));
        when(cfg.getMaximumBufferSize()).thenReturn(0x10000);
        when(ctx.getBufferCache()).thenReturn(new BufferCacheImpl(1, 0x10000));
        final byte[] frame = smb1ReadReply(100);
        setField(transport, "in", new ByteArrayInputStream(Arrays.copyOf(frame, frame.length - 50)));
        final byte[] read = new byte[100];
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(cfg, read, 0);
        response.setCommand(frame[8]);
        transport.peekKey();

        assertThrows(EOFException.class, () -> transport.doRecv(response));
        assertArrayEquals(new byte[100], read);
    }

    @Test
    @DisplayName("the signature of an SMB1 reply covers the whole message, also what its word count leaves out")
    void signatureCoversWhatTheWordCountLeavesOut() throws Exception {
        setField(transport, "negotiated", mock(SmbNegotiationResponse.class));
        when(cfg.getMaximumBufferSize()).thenReturn(0x10000);
        when(ctx.getBufferCache()).thenReturn(new BufferCacheImpl(1, 0x10000));
        // as Windows answers a request for the extended reply: 42 words declared, 50 sent
        final byte[] frame = new byte[4 + SmbConstants.SMB1_HEADER_LENGTH + 1 + 100 + 2];
        Encdec.enc_uint32be(frame.length - 4, frame, 0);
        frame[4] = (byte) 0xFF;
        frame[5] = 'S';
        frame[6] = 'M';
        frame[7] = 'B';
        frame[8] = (byte) 0xA2;
        final int words = 4 + SmbConstants.SMB1_HEADER_LENGTH;
        frame[words] = 42;
        frame[words + 1] = (byte) 0xFF;
        // a byte mode pipe, for which the parser does not make up for the words left out
        frame[words + 1 + 63] = 1;
        final byte[] key = new byte[16];
        new SMB1SigningDigest(key, false, 0).sign(frame, 4, frame.length - 4, new SmbComReadAndX(cfg), null);
        setField(transport, "in", new ByteArrayInputStream(frame));
        final SmbComNTCreateAndXResponse response = new SmbComNTCreateAndXResponse(cfg);
        response.setCommand(frame[8]);
        response.setExtended(true);
        response.setDigest(new SMB1SigningDigest(key));
        transport.peekKey();

        transport.doRecv(response);

        assertEquals(1, response.getFileType());
    }

    /** A successful READ_ANDX reply with its session header, carrying the given number of bytes. */
    private static byte[] smb1ReadReply(final int length) {
        return smb1ReadReply(length, 0);
    }

    private static byte[] smb1ReadReply(final int length, final int errorCode) {
        final int data = SmbConstants.SMB1_HEADER_LENGTH + 27;
        final byte[] frame = new byte[4 + data + length];
        Encdec.enc_uint32be(frame.length - 4, frame, 0);
        frame[4] = (byte) 0xFF;
        frame[5] = 'S';
        frame[6] = 'M';
        frame[7] = 'B';
        frame[8] = 0x2E;
        SMBUtil.writeInt4(errorCode, frame, 9);
        frame[36] = 12; // word count
        frame[37] = (byte) 0xFF; // no further command
        SMBUtil.writeInt2(length, frame, 47);
        SMBUtil.writeInt2(data, frame, 49);
        SMBUtil.writeInt2(length, frame, 61); // byte count
        return frame;
    }

    @ParameterizedTest(name = "error code {0}")
    @ValueSource(ints = { NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED, 0x00EA0001 })
    @DisplayName("an SMB1 status that is carried on from does not get a reply past the signature check")
    void anUnverifiedSmb1ReplyWithAContinuingStatusFails(final int errorCode) throws Exception {
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(cfg, new byte[4], 0);
        final SMB1SigningDigest digest = mock(SMB1SigningDigest.class);
        when(digest.verify(any(), anyInt(), anyInt(), anyInt(), any())).thenReturn(true);
        response.setDigest(digest);
        response.decode(smb1ReadReply(0, errorCode), 4);

        assertThrows(SMBSignatureValidationException.class, () -> transport.checkStatus(new SmbComReadAndX(cfg), response));
    }

    @Test
    @DisplayName("one SMB1 message of a reply that did not verify is not made good by the next")
    void anUnverifiedMessageOfAReplyStaysSo() throws Exception {
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(cfg, new byte[4], 0);
        final SMB1SigningDigest digest = mock(SMB1SigningDigest.class);
        when(digest.verify(any(), anyInt(), anyInt(), anyInt(), any())).thenReturn(true, false);
        response.setDigest(digest);
        final byte[] reply = smb1ReadReply(0, NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED);
        response.decode(reply, 4);
        response.decode(reply, 4);

        assertTrue(response.isVerifyFailed());
    }

    @ParameterizedTest(name = "client enforces: {0}, extended security: {1}, forced: {2}, server requires: {3}, offers: {4}")
    @CsvSource({ "true, false, true, true, true, true", "false, true, false, true, true, true", "false, false, false, true, true, false",
            "false, true, false, false, true, false", "false, true, true, false, true, true", "false, true, true, false, false, false",
            "true, true, true, false, false, true" })
    @DisplayName("when an SMB1 reply is held to its signature")
    void whenAnSmb1ReplyIsHeldToItsSignature(final boolean clientEnforces, final boolean offersExtendedSecurity, final boolean forced,
            final boolean serverRequires, final boolean serverOffers, final boolean checked) throws Exception {
        final SmbNegotiationResponse negotiated = mock(SmbNegotiationResponse.class);
        when(negotiated.isSigningRequired()).thenReturn(serverRequires);
        when(negotiated.isSigningEnabled()).thenReturn(serverOffers);
        // as an altered negotiate reply would have it: this does not turn the check off
        when(negotiated.haveCapabilitiy(SmbConstants.CAP_EXTENDED_SECURITY)).thenReturn(false);
        when(cfg.isSigningEnforced()).thenReturn(clientEnforces);
        when(cfg.getFlags2()).thenReturn(offersExtendedSecurity ? SmbConstants.FLAGS2_EXTENDED_SECURITY_NEGOTIATION : 0);
        setField(transport, "negotiated", negotiated);
        // connected, so that asking about the negotiation does not try to connect
        setField(transport, "state", 2);
        // as for IPC$, or by the configuration
        setField(transport, "signingEnforced", forced);
        final SMB1SigningDigest digest = mock(SMB1SigningDigest.class);
        setField(transport, "digest", digest);

        final Method method = SmbTransportImpl.class.getDeclaredMethod("isSmb1ReplySigned", SMBSigningDigest.class);
        method.setAccessible(true);

        assertEquals(checked, method.invoke(transport, digest));
    }
}
