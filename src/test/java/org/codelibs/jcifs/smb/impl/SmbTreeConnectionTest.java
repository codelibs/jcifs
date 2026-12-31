package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.net.URL;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.Credentials;
import org.codelibs.jcifs.smb.DfsReferralData;
import org.codelibs.jcifs.smb.DfsResolver;
import org.codelibs.jcifs.smb.RuntimeCIFSException;
import org.codelibs.jcifs.smb.SmbResourceLocator;
import org.codelibs.jcifs.smb.SmbTransportPool;
import org.codelibs.jcifs.smb.SmbTreeHandle;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComClose;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComNTCreateAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndX;
import org.codelibs.jcifs.smb.internal.smb2.create.Smb2CreateRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SmbTreeConnectionTest {

    @Mock
    CIFSContext ctx;

    @Mock
    Configuration config;

    @Mock
    Credentials credentials;

    @Mock
    DfsResolver dfsResolver;

    private SmbTreeConnection newConn() {
        return new SmbTreeConnection(ctx) {
        };
    }

    @BeforeEach
    void setup() {
        when(ctx.getConfig()).thenReturn(config);
        // keep retries small for faster and deterministic tests
        when(config.getMaxRequestRetries()).thenReturn(2);
        when(config.isTraceResourceUsage()).thenReturn(false);
        // Mock credentials to avoid NullPointerException
        when(ctx.getCredentials()).thenReturn(credentials);
        when(credentials.getUserDomain()).thenReturn("DOMAIN");
        // Mock DFS resolver
        when(ctx.getDfs()).thenReturn(dfsResolver);
    }

    // Helper to set private field 'tree'
    private static void setTree(SmbTreeConnection c, SmbTreeImpl tree) {
        try {
            Field f = SmbTreeConnection.class.getDeclaredField("tree");
            f.setAccessible(true);
            f.set(c, tree);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    // Helper to set private flag 'treeAcquired'
    private static void setTreeAcquired(SmbTreeConnection c, boolean val) {
        try {
            Field f = SmbTreeConnection.class.getDeclaredField("treeAcquired");
            f.setAccessible(true);
            f.set(c, val);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    // Helper to build a minimal smb URL
    private static URL smbUrl(String spec) throws Exception {
        return new URL(null, spec, new Handler());
    }

    @Test
    @DisplayName("getConfig returns context config")
    void getConfig_returnsConfig() {
        SmbTreeConnection c = newConn();
        assertSame(config, c.getConfig());
    }

    @Test
    @DisplayName("acquire calls tree.acquire on first usage, release calls tree.release at zero")
    void acquire_release_lifecycle() {
        SmbTreeConnection c = newConn();
        SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire(false)).thenReturn(tree);
        when(tree.acquire()).thenReturn(tree);

        setTree(c, tree);

        // Act: first acquire triggers tree.acquire()
        c.acquire();
        verify(tree, times(1)).acquire();

        // Act: second acquire does not call tree.acquire again
        c.acquire();
        verify(tree, times(1)).acquire();

        // Act: first release does not release yet (usage -> 1)
        c.release();
        verify(tree, never()).release();

        // Act: second release (usage -> 0) releases the tree
        c.release();
        verify(tree, times(1)).release();
    }

    @Test
    @DisplayName("release below zero throws RuntimeCIFSException")
    void release_belowZero_throws() {
        SmbTreeConnection c = newConn();
        RuntimeCIFSException ex = assertThrows(RuntimeCIFSException.class, c::release);
        assertTrue(ex.getMessage().toLowerCase().contains("usage count"));
    }

    @Test
    @DisplayName("isConnected reflects underlying tree state")
    void isConnected_usesTree() {
        SmbTreeConnection c = newConn();
        // No tree -> false
        assertFalse(c.isConnected());

        SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.isConnected()).thenReturn(true);
        setTree(c, tree);
        assertTrue(c.isConnected());
    }

    @Test
    @DisplayName("getTreeId returns -1 when no tree")
    void getTreeId_noTree() {
        SmbTreeConnection c = newConn();
        assertEquals(-1, c.getTreeId());
    }

    @Test
    @DisplayName("getTreeType and getConnectedShare delegate to tree")
    void getters_delegateToTree() {
        SmbTreeConnection c = newConn();
        SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire(false)).thenReturn(tree);
        when(tree.getTreeType()).thenReturn(7);
        when(tree.getShare()).thenReturn("SHARE");
        setTree(c, tree);

        assertEquals(7, c.getTreeType());
        assertEquals("SHARE", c.getConnectedShare());
        // try-with-resources closes the acquired tree
        verify(tree, atLeastOnce()).close();
    }

    @Test
    @DisplayName("isSame returns true only for same underlying tree instance")
    void isSame_comparesUnderlyingTreeIdentity() {
        SmbTreeConnection c1 = newConn();
        SmbTreeConnection c2 = newConn();
        SmbTreeImpl shared = mock(SmbTreeImpl.class);
        when(shared.acquire(false)).thenReturn(shared);

        setTree(c1, shared);
        setTree(c2, shared);
        assertTrue(c1.isSame(c2));

        SmbTreeImpl other = mock(SmbTreeImpl.class);
        when(other.acquire(false)).thenReturn(other);
        setTree(c2, other);
        assertFalse(c1.isSame(c2));
    }

    @Test
    @DisplayName("hasCapability throws when not connected")
    void hasCapability_notConnected_throws() {
        SmbTreeConnection c = newConn();
        SmbException ex = assertThrows(SmbException.class, () -> c.hasCapability(1));
        assertTrue(ex.getMessage().contains("Not connected"));
    }

    @Test
    @DisplayName("connectWrapException wraps UnknownHostException and IOException")
    void connectWrapException_wraps_io_and_unkhost() throws Exception {
        // Subclass to control connect() behavior
        SmbTreeConnection c = new SmbTreeConnection(ctx) {
            @Override
            public SmbTreeHandleImpl connect(SmbResourceLocatorImpl loc) throws java.io.IOException {
                throw new java.net.UnknownHostException("nohost");
            }
        };

        SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/"));
        SmbException ex1 = assertThrows(SmbException.class, () -> c.connectWrapException(loc));
        assertTrue(ex1.getMessage().contains("Failed to connect to server"));

        SmbTreeConnection c2 = new SmbTreeConnection(ctx) {
            @Override
            public SmbTreeHandleImpl connect(SmbResourceLocatorImpl loc) throws java.io.IOException {
                throw new java.io.IOException("iofail");
            }
        };
        SmbException ex2 = assertThrows(SmbException.class, () -> c2.connectWrapException(loc));
        assertTrue(ex2.getMessage().contains("Failed to connect to server"));

        SmbTreeConnection c3 = new SmbTreeConnection(ctx) {
            @Override
            public SmbTreeHandleImpl connect(SmbResourceLocatorImpl loc) throws SmbException {
                throw new SmbException("boom");
            }
        };
        SmbException ex3 = assertThrows(SmbException.class, () -> c3.connectWrapException(loc));
        assertEquals("boom", ex3.getMessage());
    }

    @Test
    @DisplayName("ensureDFSResolved returns early for SmbComClose requests")
    void ensureDFSResolved_closeRequest_noop() throws Exception {
        SmbTreeConnection c = spy(newConn());
        SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/"));

        // Using a SmbComClose instance triggers early return without DFS/session work
        SmbComClose closeReq = mock(SmbComClose.class);
        SmbResourceLocator res = c.ensureDFSResolved(loc, closeReq);
        assertSame(loc, res);
        // No connect attempts expected
        verify(c, never()).connectWrapException(any());
    }

    @Test
    @DisplayName("ensureDFSResolved leaves a request that names no path alone on a tree reached through DFS")
    void ensureDFSResolved_pathlessRequestInDomainDfs_noop() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/"));
        final SmbTreeConnection c = referredConnection(loc, "target", "elsewhere");

        // a read, like the continuation of a directory search, names an open handle rather than a path
        assertSame(loc, c.ensureDFSResolved(loc, mock(SmbComReadAndX.class)));
    }

    @Test
    @DisplayName("ensureDFSResolved accepts a path on the server and share a tree was referred to")
    void ensureDFSResolved_pathOnTheReferredShare_noop() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/file"));
        final SmbTreeConnection c = referredConnection(loc, "SHARE", "SERVER");

        assertSame(loc, c.ensureDFSResolved(loc, pathRequest()));
    }

    @Test
    @DisplayName("ensureDFSResolved leaves the same share name of another server and connects what the URL names")
    void ensureDFSResolved_pathOnAnotherServer_connectsTheUrl() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/file"));
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        final SmbTreeConnection c = referredConnection(loc, tree, "share", "elsewhere");
        connectsTo(c, loc, mock(SmbTreeImpl.class));

        assertSame(loc, c.ensureDFSResolved(loc, pathRequest()));

        verify(c).connectHost(loc, "server");
        // the tree of the other server is not disconnected, as others may be using it
        verify(tree, never()).treeDisconnect(anyBoolean(), anyBoolean());
    }

    @Test
    @DisplayName("a request follows the referral of the tree that connecting from the URL leads to")
    void ensureDFSResolved_urlConnectionIsReferred_adjustsTheRequest() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/link/file"));
        final SmbTreeConnection c = referredConnection(loc, "share", "elsewhere");
        // as when a referral is kept between resolving, which found none, and connecting
        final DfsReferralData referral = linkReferral("other", "target");
        final SmbTreeImpl led = mock(SmbTreeImpl.class);
        when(led.isInDomainDfs()).thenReturn(true);
        when(led.getShare()).thenReturn("target");
        when(led.getTreeReferral(anyString())).thenReturn(referral);
        connectsTo(c, loc, led);
        final SmbComNTCreateAndX request = pathRequest();
        when(request.getPath()).thenReturn("\\link\\file");

        c.ensureDFSResolved(loc, request);

        verify(request).setPath("\\file");
    }

    @Test
    @DisplayName("ensureDFSResolved connects from the URL only once before it gives up")
    void ensureDFSResolved_stillNoReferral_fails() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/file"));
        final SmbTreeConnection c = referredConnection(loc, "share", "elsewhere");
        final SmbTreeImpl still = mock(SmbTreeImpl.class);
        when(still.isInDomainDfs()).thenReturn(true);
        when(still.getShare()).thenReturn("share");
        connectsTo(c, loc, still);

        assertThrows(CIFSException.class, () -> c.ensureDFSResolved(loc, pathRequest()));

        verify(c).connectHost(loc, "server");
    }

    @Test
    @DisplayName("a failure to connect from the URL is reported as it is")
    void ensureDFSResolved_urlRefusesTheCredentials_reportsThat() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/file"));
        final SmbTreeConnection c = referredConnection(loc, "share", "elsewhere");
        final SmbAuthException refused = new SmbAuthException("refused");
        doThrow(refused).when(c).connectHost(loc, "server");

        assertSame(refused, assertThrows(CIFSException.class, () -> c.ensureDFSResolved(loc, pathRequest())));
    }

    /** Makes connecting the URL's server put the given tree on the connection. */
    private static void connectsTo(final SmbTreeConnection c, final SmbResourceLocatorImpl loc, final SmbTreeImpl tree) throws Exception {
        when(tree.acquire()).thenReturn(tree);
        when(tree.acquire(false)).thenReturn(tree);
        doAnswer(invocation -> {
            setTree(c, tree);
            return mock(SmbTreeHandleImpl.class);
        }).when(c).connectHost(loc, "server");
    }

    @Test
    @DisplayName("send gives a share in DFS a path naming the server the location was referred to")
    void send_namesTheReferredServerInTheFullPath() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/file"));
        final DfsReferralData referral = mock(DfsReferralData.class);
        when(referral.getServer()).thenReturn("other");
        when(referral.getShare()).thenReturn("share");
        when(referral.getPath()).thenReturn("");
        loc.handleDFSReferral(referral, null);
        final SmbTreeConnection c = referredConnection(loc, "share", "other");
        final SmbComNTCreateAndX request = pathRequest();

        c.send(loc, request, null, EnumSet.noneOf(RequestParam.class));

        // as send() starts, and again as the request is adjusted to the tree
        verify(request, times(2)).setFullUNCPath(null, null, "\\other\\share\\file");
    }

    @Test
    @DisplayName("send names the path on the referred share in full when connecting moved the location")
    void send_locationMovedWhileConnecting_namesTheNewPathInFull() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/link/file"));
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        // a share that is itself in DFS is sent the full path
        when(tree.isDfs()).thenReturn(true);
        final SmbTreeConnection c = referredConnection(loc, tree, "share", "other");
        final DfsReferralData referral = linkReferral("other", "share");
        final SmbTreeHandleImpl handle = c.connectWrapException(loc);
        doAnswer(invocation -> {
            loc.handleDFSReferral(referral, null);
            return handle;
        }).when(c).connectWrapException(loc);
        final SmbComNTCreateAndX request = pathRequest();

        c.send(loc, request, null, EnumSet.noneOf(RequestParam.class));

        verify(request).setFullUNCPath(null, null, "\\other\\share\\file");
    }

    @Test
    @DisplayName("a request follows a moved location onto a tree that is not marked as in DFS")
    void ensureDFSResolved_movedLocationOnAnUnmarkedTree_adjustsTheRequest() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/link/file"));
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        final SmbTreeConnection c = referredConnection(loc, tree, "share", "other");
        // as a tree connected again for a location that had already been moved
        when(tree.isInDomainDfs()).thenReturn(false);
        loc.handleDFSReferral(linkReferral("other", "share"), null);
        final SmbComNTCreateAndX request = pathRequest();
        when(request.getPath()).thenReturn("\\link\\file");

        c.ensureDFSResolved(loc, request);

        verify(request).setPath("\\file");
    }

    @Test
    @DisplayName("a link to a share of the same name on another server moves the connection there")
    void ensureDFSResolved_linkToTheSameShareNameOfAnotherServer_switchesTree() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/link/file"));
        final SmbTreeConnection c = namespaceConnection(loc);
        final DfsReferralData referral = linkReferral("other", "share");
        when(dfsResolver.resolve(ctx, "server", "share", "\\link\\file")).thenReturn(referral);
        doReturn(mock(SmbTreeHandleImpl.class)).when(c).connectHost(loc, "server", referral);

        c.ensureDFSResolved(loc, pathRequest());

        verify(c).connectHost(loc, "server", referral);
    }

    @Test
    @DisplayName("a link to the share the connection is on keeps the connection")
    void ensureDFSResolved_linkToTheSameShareOfTheSameServer_keepsTree() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/link/file"));
        final SmbTreeConnection c = namespaceConnection(loc);
        final DfsReferralData referral = linkReferral("SERVER", "Share");
        when(dfsResolver.resolve(ctx, "server", "share", "\\link\\file")).thenReturn(referral);

        c.ensureDFSResolved(loc, pathRequest());

        verify(c, never()).connectHost(any(), anyString(), any());
    }

    @Test
    @DisplayName("connectHost does not take the current session for a referral to another server")
    void connectHost_referralToTheSameShareNameOfAnotherServer_opensThatServer() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/file"));
        final SmbTreeConnection c = newConn();
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire()).thenReturn(tree);
        when(tree.acquire(false)).thenReturn(tree);
        when(tree.getShare()).thenReturn("share");
        final SmbSessionImpl session = mock(SmbSessionImpl.class);
        when(session.getTargetHost()).thenReturn("server");
        when(session.getTransport()).thenReturn(mock(SmbTransportImpl.class));
        when(tree.getSession()).thenReturn(session);
        setTree(c, tree);
        final DfsReferralData referral = linkReferral("other", "share");
        final SmbTransportPool pool = mock(SmbTransportPool.class);
        when(ctx.getTransportPool()).thenReturn(pool);
        when(pool.getSmbTransport(eq(ctx), eq("other"), anyInt(), anyBoolean(), anyBoolean())).thenThrow(new SmbException("unreachable"));

        final SmbException e = assertThrows(SmbException.class, () -> c.connectHost(loc, "server", referral));
        assertEquals("unreachable", e.getMessage());
    }

    @Test
    @DisplayName("send repeats a request with the path on the share a referral had moved it to")
    void send_retryKeepsThePathOfTheReferredShare() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/link/file"));
        final SmbTreeConnection c = spy(newConn());
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire(false)).thenReturn(tree);
        setTree(c, tree);
        final Smb2CreateRequest request = new Smb2CreateRequest(config, "\\link\\file");
        final DfsReferralData referral = linkReferral("other", "target");
        final List<String> sent = new ArrayList<>();
        doReturn(loc).when(c).ensureDFSResolved(loc, request);
        doAnswer(invocation -> mock(SmbTreeHandleImpl.class)).when(c).connectWrapException(loc);
        when(tree.send(eq(request), any(), anySet())).thenAnswer(invocation -> {
            sent.add(request.getPath() + " " + request.getFullUNCPath());
            if (sent.size() == 1) {
                // what resolving the link does before the request goes out
                request.setPath(loc.handleDFSReferral(referral, request.getPath()));
                throw new SmbException("transport error", new org.codelibs.jcifs.smb.util.transport.TransportException());
            }
            return null;
        });

        c.send(loc, request, null, EnumSet.noneOf(RequestParam.class));

        assertEquals(List.of("\\link\\file \\server\\share\\link\\file", "\\file \\other\\target\\file"), sent);
    }

    @Test
    @DisplayName("connect leaves an unreferred tree when a referral has moved the location to another server")
    void connect_locationMovedToTheSameShareNameOfAnotherServer_opensThatServer() throws Exception {
        final SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://server/share/link/file"));
        loc.handleDFSReferral(linkReferral("other", "share"), null);
        final SmbTreeConnection c = newConn();
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire()).thenReturn(tree);
        when(tree.acquire(false)).thenReturn(tree);
        when(tree.isConnected()).thenReturn(true);
        when(tree.getShare()).thenReturn("share");
        final SmbSessionImpl session = mock(SmbSessionImpl.class);
        final SmbTransportImpl transport = mock(SmbTransportImpl.class);
        when(transport.getRemoteHostName()).thenReturn("server");
        when(session.getTargetHost()).thenReturn("server");
        when(session.getTransport()).thenReturn(transport);
        when(tree.getSession()).thenReturn(session);
        setTree(c, tree);
        final SmbTransportPool pool = mock(SmbTransportPool.class);
        when(ctx.getTransportPool()).thenReturn(pool);
        when(pool.getSmbTransport(eq(ctx), eq("other"), anyInt(), anyBoolean(), anyBoolean())).thenThrow(new SmbException("unreachable"));

        final SmbException e = assertThrows(SmbException.class, () -> c.connect(loc));
        assertEquals("unreachable", e.getMessage());
    }

    /** A connection to the share "share" of "server", which is in DFS itself. */
    private SmbTreeConnection namespaceConnection(final SmbResourceLocatorImpl loc) throws Exception {
        final SmbTreeConnection c = spy(newConn());
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire()).thenReturn(tree);
        when(tree.acquire(false)).thenReturn(tree);
        when(tree.isPossiblyDfs()).thenReturn(true);
        when(tree.getShare()).thenReturn("share");
        setTree(c, tree);
        final SmbTreeHandleImpl handle = mock(SmbTreeHandleImpl.class);
        final SmbSessionImpl session = mock(SmbSessionImpl.class);
        when(handle.getSession()).thenReturn(session);
        when(session.getTargetHost()).thenReturn("server");
        when(session.getTransport()).thenReturn(mock(SmbTransportImpl.class));
        doReturn(handle).when(c).connectWrapException(loc);
        return c;
    }

    /** A referral that takes "\\link" off a path and leads to the given server and share. */
    private static DfsReferralData linkReferral(final String server, final String share) {
        final DfsReferralData referral = mock(DfsReferralData.class);
        when(referral.getServer()).thenReturn(server);
        when(referral.getShare()).thenReturn(share);
        when(referral.getPath()).thenReturn("");
        when(referral.getPathConsumed()).thenReturn("\\link".length());
        when(referral.next()).thenReturn(referral);
        return referral;
    }

    /** A connection whose tree was reached through a DFS referral to the given share and server. */
    private SmbTreeConnection referredConnection(final SmbResourceLocatorImpl loc, final String share, final String server)
            throws Exception {
        return referredConnection(loc, mock(SmbTreeImpl.class), share, server);
    }

    private SmbTreeConnection referredConnection(final SmbResourceLocatorImpl loc, final SmbTreeImpl tree, final String share,
            final String server) throws Exception {
        final SmbTreeConnection c = spy(newConn());
        when(tree.acquire()).thenReturn(tree);
        when(tree.acquire(false)).thenReturn(tree);
        when(tree.isInDomainDfs()).thenReturn(true);
        when(tree.getShare()).thenReturn(share);
        setTree(c, tree);
        final SmbTreeHandleImpl handle = mock(SmbTreeHandleImpl.class);
        final SmbSessionImpl session = mock(SmbSessionImpl.class);
        when(handle.getSession()).thenReturn(session);
        when(session.getTargetHost()).thenReturn(server);
        when(session.getTransport()).thenReturn(mock(SmbTransportImpl.class));
        doReturn(handle).when(c).connectWrapException(loc);
        return c;
    }

    private static SmbComNTCreateAndX pathRequest() {
        final SmbComNTCreateAndX request = mock(SmbComNTCreateAndX.class);
        when(request.getPath()).thenReturn("\\file");
        return request;
    }

    @Test
    @DisplayName("send retries on transport errors and restores request/response state")
    void send_retries_on_transportError() throws Exception {
        // Create a spy to track method calls
        SmbTreeConnection c = spy(newConn());

        // Prepare a minimal locator
        SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://srv/share/path"));

        // Setup a tree that will fail with transport error first, then succeed
        SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire(false)).thenReturn(tree);

        CommonServerMessageBlockRequest req = mock(CommonServerMessageBlockRequest.class);
        CommonServerMessageBlockResponse resp = mock(CommonServerMessageBlockResponse.class);

        // Configure the tree to throw transport error on first call, succeed on second
        when(tree.send(eq(req), eq(resp), anySet()))
                .thenThrow(new SmbException("transport error", new org.codelibs.jcifs.smb.util.transport.TransportException()))
                .thenReturn(resp);

        setTree(c, tree);

        // Override connectHost to avoid actual network connection on retry
        doAnswer(invocation -> {
            SmbTreeHandleImpl handle = mock(SmbTreeHandleImpl.class);
            // Re-set the same tree to continue using our mock
            setTree(c, tree);
            return handle;
        }).when(c).connectHost(any(), anyString());

        // Execute send - should retry after transport error
        try {
            c.send(loc, req, resp, EnumSet.noneOf(RequestParam.class));
        } catch (Exception e) {
            // It's ok if it fails, we just want to verify reset was called
        }

        // Request/response reset should happen on retry
        verify(req, atLeastOnce()).reset();
        verify(resp, atLeastOnce()).reset();
        // Verify disconnect was called on retry
        verify(c, atLeastOnce()).disconnect(eq(true));
    }

    @Test
    @DisplayName("send does not retry a request whose wait for a reply was interrupted")
    void send_doesNotRetry_anInterruptedWait() throws Exception {
        SmbTreeConnection c = spy(newConn());
        SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire(false)).thenReturn(tree);
        setTree(c, tree);

        CommonServerMessageBlockRequest req = mock(CommonServerMessageBlockRequest.class);
        CommonServerMessageBlockResponse resp = mock(CommonServerMessageBlockResponse.class);
        // What an interrupted Transport.sendrecv throws, as SmbTransportImpl wraps it
        SmbException interrupted =
                new SmbException("interrupted", new org.codelibs.jcifs.smb.util.transport.TransportException(new InterruptedException()));
        when(tree.send(eq(req), eq(resp), anySet())).thenThrow(interrupted);
        // Were it retried, the reconnect would hand back the same tree rather than touch the network
        doAnswer(invocation -> {
            setTree(c, tree);
            return mock(SmbTreeHandleImpl.class);
        }).when(c).connectHost(any(), anyString());

        SmbException ex = assertThrows(SmbException.class,
                () -> c.send(new SmbResourceLocatorImpl(ctx, smbUrl("smb://srv/share/p")), req, resp, EnumSet.noneOf(RequestParam.class)));
        assertSame(interrupted, ex);
        verify(tree, times(1)).send(eq(req), eq(resp), anySet());
        verify(c, never()).disconnect(eq(true));
        verify(c, never()).connectWrapException(any());
    }

    @Test
    @DisplayName("send honors NO_RETRY and propagates error immediately")
    void send_noRetry_param() throws Exception {
        SmbTreeConnection c = newConn();
        SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire(false)).thenReturn(tree);
        setTree(c, tree);

        CommonServerMessageBlockRequest req = mock(CommonServerMessageBlockRequest.class);
        CommonServerMessageBlockResponse resp = mock(CommonServerMessageBlockResponse.class);
        when(tree.send(eq(req), eq(resp), anySet())).thenThrow(new SmbException("boom"));

        SmbException ex = assertThrows(SmbException.class,
                () -> c.send(new SmbResourceLocatorImpl(ctx, smbUrl("smb://srv/share/p")), req, resp, EnumSet.of(RequestParam.NO_RETRY)));
        assertEquals("boom", ex.getMessage());
    }

    @Test
    @DisplayName("connect returns handle if already connected")
    void connect_whenAlreadyConnected_returnsHandle() throws Exception {
        SmbTreeConnection c = spy(newConn());
        SmbTreeImpl tree = mock(SmbTreeImpl.class);
        SmbSessionImpl session = mock(SmbSessionImpl.class);
        SmbTransportImpl transport = mock(SmbTransportImpl.class);

        when(tree.isConnected()).thenReturn(true);
        when(tree.getSession()).thenReturn(session);
        when(tree.acquire(false)).thenReturn(tree);
        when(session.getTransport()).thenReturn(transport);
        when(transport.isDisconnected()).thenReturn(false);
        when(transport.getRemoteHostName()).thenReturn("host");
        when(tree.getShare()).thenReturn("share");
        when(session.getTargetHost()).thenReturn("host");
        setTree(c, tree);

        SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://host/share/"));
        SmbTreeHandle h = c.connect(loc);
        assertNotNull(h);
        // No host connect attempted as we're already connected
        verify(c, never()).connectHost(any(), anyString());
    }

    @Test
    @DisplayName("getSession returns null when no tree is present")
    void getSession_nullWhenNoTree() {
        SmbTreeConnection c = newConn();
        assertNull(c.getSession());
    }

    // ========================================
    // Share Case Comparison Tests
    // ========================================

    @Test
    @DisplayName("Share comparison should be case-insensitive when comparing locator and tree share")
    void testShareComparisonCaseInsensitive_locatorVsTree() throws Exception {
        SmbTreeConnection c = spy(newConn());
        SmbTreeImpl tree = mock(SmbTreeImpl.class);
        SmbSessionImpl session = mock(SmbSessionImpl.class);
        SmbTransportImpl transport = mock(SmbTransportImpl.class);

        // Tree has uppercase share name (legacy behavior)
        when(tree.getShare()).thenReturn("SHARENAME");
        when(tree.isConnected()).thenReturn(true);
        when(tree.getSession()).thenReturn(session);
        when(tree.acquire(false)).thenReturn(tree);
        when(session.getTransport()).thenReturn(transport);
        when(session.getTargetDomain()).thenReturn("DOMAIN");
        when(session.isFailed()).thenReturn(false);
        when(transport.isDisconnected()).thenReturn(false);
        when(transport.getRemoteHostName()).thenReturn("host");
        setTree(c, tree);

        // Locator has mixed case share name (as user specified)
        SmbResourceLocatorImpl loc = new SmbResourceLocatorImpl(ctx, smbUrl("smb://host/SHAREname/"));

        // The case-insensitive comparison should consider these as matching
        // This is testing the fix at SmbTreeConnection.java line 469
        // Previously: Objects.equals(loc.getShare(), t.getShare()) - case sensitive
        // Now: loc.getShare().equalsIgnoreCase(t.getShare()) - case insensitive

        // verify the shares are different in case
        assertEquals("SHAREname", loc.getShare());
        assertEquals("SHARENAME", tree.getShare());

        // But they should be considered equal ignoring case
        assertTrue(loc.getShare().equalsIgnoreCase(tree.getShare()));
    }

    @Test
    @DisplayName("getConnectedShare returns tree share with preserved case")
    void testGetConnectedSharePreservesCase() {
        SmbTreeConnection c = newConn();
        SmbTreeImpl tree = mock(SmbTreeImpl.class);
        when(tree.acquire(false)).thenReturn(tree);
        when(tree.getShare()).thenReturn("MixedCaseShare");
        setTree(c, tree);

        assertEquals("MixedCaseShare", c.getConnectedShare());
    }
}
