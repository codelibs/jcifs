/* org.codelibs.jcifs.smb smb client library in Java
 * Copyright (C) 2000  "Michael B. Allen" <jcifs at samba dot org>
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

package org.codelibs.jcifs.smb.impl;

import java.io.IOException;
import java.lang.ref.WeakReference;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.PrivilegedActionException;
import java.security.PrivilegedExceptionAction;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import javax.security.auth.Subject;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.RuntimeCIFSException;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.SmbSession;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlock;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockResponse;
import org.codelibs.jcifs.smb.internal.RequestWithPath;
import org.codelibs.jcifs.smb.internal.SMBSigningDigest;
import org.codelibs.jcifs.smb.internal.smb1.SMB1SigningDigest;
import org.codelibs.jcifs.smb.internal.smb1.ServerMessageBlock;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComBlankResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComLogoffAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComNegotiateResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComSessionSetupAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComSessionSetupAndXResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComTreeConnectAndX;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2Request;
import org.codelibs.jcifs.smb.internal.smb2.Smb2Constants;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EncryptionContext;
import org.codelibs.jcifs.smb.internal.smb2.Smb2SigningDigest;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateResponse;
import org.codelibs.jcifs.smb.internal.smb2.session.Smb2LogoffRequest;
import org.codelibs.jcifs.smb.internal.smb2.session.Smb2SessionSetupRequest;
import org.codelibs.jcifs.smb.internal.smb2.session.Smb2SessionSetupResponse;
import org.codelibs.jcifs.smb.util.Hexdump;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 *
 */
final class SmbSessionImpl implements SmbSessionInternal {

    private static final Logger log = LoggerFactory.getLogger(SmbSessionImpl.class);

    /*
     * 0 - not connected
     * 1 - connecting
     * 2 - connected
     * 3 - disconnecting
     */
    private final AtomicInteger connectionState = new AtomicInteger();
    private int uid;
    private List<SmbTreeImpl> trees;

    private final SmbTransportImpl transport;
    private long expiration;
    private String netbiosName = null;

    private CIFSContext transportContext;

    private CredentialsInternal credentials;
    private byte[] sessionKey;
    private boolean extendedSecurity;

    private final AtomicLong usageCount = new AtomicLong(1);
    private final AtomicBoolean transportAcquired = new AtomicBoolean(true);

    private long sessionId;

    /**
     * The opens of this session, by file id - MS-SMB2 Session.OpenTable.
     *
     * <p>
     * An oplock break names only the file it breaks, so 3.2.5.19.1 has the client find the open here in order to
     * acknowledge it: the acknowledgement has to carry the session and tree of the open, and the notification's own
     * header carries neither (TreeId is always zero, SessionId is zero on several servers).
     * </p>
     */
    private final Map<ByteBuffer, WeakReference<SmbFileHandleImpl>> opens = new ConcurrentHashMap<>();

    private SMBSigningDigest digest;
    private Smb2EncryptionContext encryptionContext;
    /** Whether the server required encryption for every message on this session (SMB2_SESSION_FLAG_ENCRYPT_DATA). */
    private boolean encryptData;

    private final String targetDomain;
    private final String targetHost;

    private byte[] preauthIntegrityHash;

    SmbSessionImpl(CIFSContext tf, String targetHost, String targetDomain, SmbTransportImpl transport) {
        this.transportContext = tf;
        this.targetDomain = targetDomain;
        this.targetHost = targetHost;
        this.transport = transport.acquire();
        this.trees = new ArrayList<>();
        final var providedCredentials = tf.getCredentials();
        final CredentialsInternal internalCredentials =
                providedCredentials != null ? providedCredentials.unwrap(CredentialsInternal.class) : null;
        if (internalCredentials == null) {
            final String credentialType = providedCredentials != null ? providedCredentials.getClass().getName() : "null";
            throw new IllegalArgumentException("Credentials must implement CredentialsInternal, but got: " + credentialType);
        }
        this.credentials = internalCredentials.clone();
    }

    /**
     * @return the configuration used by this session
     */
    @Override
    public Configuration getConfig() {
        return this.transportContext.getConfig();
    }

    /**
     * @return the targetDomain
     */
    public String getTargetDomain() {
        return this.targetDomain;
    }

    /**
     * @return the targetHost
     */
    public String getTargetHost() {
        return this.targetHost;
    }

    /**
     * @return whether the session is in use
     */
    @Override
    public boolean isInUse() {
        return this.usageCount.get() > 0;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.SmbSession#unwrap(java.lang.Class)
     */
    @SuppressWarnings("unchecked")
    @Override
    public <T extends SmbSession> T unwrap(Class<T> type) {
        if (type.isAssignableFrom(this.getClass())) {
            return (T) this;
        }
        throw new ClassCastException();
    }

    /**
     * @return session increased usage count
     */
    public SmbSessionImpl acquire() {
        long usage = this.usageCount.incrementAndGet();
        if (log.isTraceEnabled()) {
            log.trace("Acquire session " + usage + " " + this);
        }

        if (usage == 1) {
            synchronized (this) {
                if (this.transportAcquired.compareAndSet(false, true)) {
                    log.debug("Reacquire transport");
                    this.transport.acquire();
                }
            }
        }

        return this;
    }

    /**
     * {@inheritDoc}
     *
     * @see java.lang.Object#finalize()
     */
    @Override
    @SuppressWarnings("removal")
    protected void finalize() throws Throwable {
        if (isConnected() && this.usageCount.get() != 0) {
            log.warn("Session was not properly released");
        }
    }

    /**
     * {@inheritDoc}
     *
     * @see java.lang.AutoCloseable#close()
     */
    @Override
    public void close() {
        release();
    }

    /**
     *
     */
    public void release() {
        long usage = this.usageCount.decrementAndGet();
        if (log.isTraceEnabled()) {
            log.trace("Release session " + usage + " " + this);
        }

        if (usage == 0) {
            if (log.isDebugEnabled()) {
                log.debug("Usage dropped to zero, release connection " + this.transport);
            }
            synchronized (this) {
                if (this.transportAcquired.compareAndSet(true, false)) {
                    this.transport.release();
                }
            }
        } else if (usage < 0) {
            throw new RuntimeCIFSException("Usage count dropped below zero");
        }
    }

    /**
     * @return the sessionKey
     * @throws CIFSException
     */
    @Override
    public byte[] getSessionKey() throws CIFSException {
        if (this.sessionKey == null) {
            throw new CIFSException("No session key available");
        }
        return this.sessionKey;
    }

    @Override
    public SmbTreeImpl getSmbTree(String share, String service) {
        if (share == null) {
            share = "IPC$";
        }

        synchronized (this.trees) {
            for (SmbTreeImpl t : this.trees) {
                if (t.matches(share, service)) {
                    return t.acquire();
                }
            }
            SmbTreeImpl t = new SmbTreeImpl(this, share, service);
            t.acquire();
            this.trees.add(t);
            return t;
        }
    }

    /**
     * Establish a tree connection with the configured logon share
     *
     * @throws SmbException
     */
    @Override
    public void treeConnectLogon() throws SmbException {
        String logonShare = getContext().getConfig().getLogonShare();
        if (logonShare == null || logonShare.isEmpty()) {
            throw new SmbException("Logon share is not defined");
        }
        try (SmbTreeImpl t = getSmbTree(logonShare, null)) {
            t.treeConnect(null, null);
        } catch (CIFSException e) {
            throw SmbException.wrap(e);
        }
    }

    boolean isSignatureSetupRequired() throws SmbException {
        SMBSigningDigest cur = getDigest();
        if (cur != null) {
            return false;
        }
        if (this.transport.isSigningEnforced()) {
            return true;
        }
        return this.transport.getNegotiateResponse().isSigningNegotiated();
    }

    /**
     * @param digest
     *            the digest to set
     * @throws SmbException
     */
    private void setDigest(SMBSigningDigest digest) throws SmbException {
        if (this.transport.isSMB2()) {
            this.digest = digest;
        } else {
            this.transport.setDigest(digest);
        }
    }

    /**
     * @return the digest
     * @throws SmbException
     */
    public SMBSigningDigest getDigest() throws SmbException {
        if (this.digest != null) {
            return this.digest;
        }
        return this.transport.getDigest();
    }

    /**
     * @param tf
     * @param tdom
     * @param thost
     * @return
     */
    protected boolean matches(CIFSContext tf, String thost, String tdom) {
        return Objects.equals(this.getCredentials(), tf.getCredentials()) && Objects.equals(this.targetHost, thost)
                && Objects.equals(this.targetDomain, tdom);
    }

    <T extends CommonServerMessageBlockResponse> T send(CommonServerMessageBlockRequest request, T response) throws CIFSException {
        return send(request, response, Collections.<RequestParam> emptySet());
    }

    <T extends CommonServerMessageBlockResponse> T send(CommonServerMessageBlockRequest request, T response, Set<RequestParam> params)
            throws CIFSException {
        try (SmbTransportImpl trans = getTransport()) {
            if (response != null) {
                response.clearReceived();
                response.setExtendedSecurity(this.extendedSecurity);
            }

            try {
                if (params.contains(RequestParam.NO_TIMEOUT)) {
                    this.expiration = -1;
                } else {
                    this.expiration = System.currentTimeMillis() + this.transportContext.getConfig().getSoTimeout();
                }

                T chainedResponse;
                try {
                    chainedResponse = sessionSetup(request, response);
                } catch (GeneralSecurityException e) {
                    throw new SmbException("Session setup failed", e);
                }

                if (chainedResponse != null && chainedResponse.isReceived()) {
                    return chainedResponse;
                }

                if (request instanceof SmbComTreeConnectAndX tcax) {
                    if (this.netbiosName != null && tcax.getPath().endsWith("\\IPC$")) {
                        /*
                         * Some pipes may require that the hostname in the tree connect
                         * be the netbios name. So if we have the netbios server name
                         * from the NTLMSSP type 2 message, and the share is IPC$, we
                         * assert that the tree connect path uses the netbios hostname.
                         */
                        tcax.setPath("\\\\" + this.netbiosName + "\\IPC$");
                    }
                }

                request.setSessionId(this.sessionId);
                request.setUid(this.uid);

                if (isEncryptionMandatory() && request instanceof final ServerMessageBlock2 smb2Request) {
                    smb2Request.setEncrypt(true);
                }

                // An encrypted message is authenticated by the AEAD tag, not by a signature (MS-SMB2 3.1.4.1), and
                // servers do not sign inside a transform header. Signing here would make the peer reject it.
                final boolean encrypting = request instanceof final ServerMessageBlock2 smb2Req && smb2Req.isEncrypt();
                if (!encrypting && request.getDigest() == null) {
                    request.setDigest(getDigest());
                }

                if (request instanceof RequestWithPath rpath) {
                    ((RequestWithPath) request).setFullUNCPath(getTargetDomain(), getTargetHost(), rpath.getFullUNCPath());
                }

                try {
                    if (log.isTraceEnabled()) {
                        log.trace("Request " + request);
                    }
                    try {
                        response = this.transport.send(request, response, params);
                    } catch (SmbException e) {
                        if (e.getNtStatus() != 0xC000035C && e.getNtStatus() != 0xC0000203 || !trans.isSMB2()) {
                            throw e;
                        }
                        if (e.getNtStatus() == 0xC0000203) { // USER_SESSION_DELETED
                            try {
                                log.warn("Got NT_STATUS_USER_SESSION_DELETED, disconnecting transport");
                                this.transport.disconnect(true);
                            } catch (IOException e1) {
                                log.warn("Got NT_STATUS_USER_SESSION_DELETED, disconnected transport with error", e1);
                            }
                        }
                        log.debug("Session expired, trying reauth", e);
                        return reauthenticate(trans, this.targetDomain, request, response, params);
                    }
                    if (log.isTraceEnabled()) {
                        log.trace("Response " + response);
                    }
                    return response;
                } catch (DfsReferral r) {
                    if (log.isDebugEnabled()) {
                        log.debug("Have referral " + r);
                    }
                    throw r;
                } catch (SmbException se) {
                    if (log.isTraceEnabled()) {
                        log.trace("Send failed", se);
                        log.trace("Request: " + request);
                        log.trace("Response: " + response);
                    }
                    throw se;
                }
            } finally {
                request.setDigest(null);
                this.expiration = System.currentTimeMillis() + this.transportContext.getConfig().getSoTimeout();
            }
        }
    }

    <T extends CommonServerMessageBlock> T sessionSetup(CommonServerMessageBlockRequest chained, T chainedResponse)
            throws CIFSException, GeneralSecurityException {
        try (SmbTransportImpl trans = getTransport()) {
            synchronized (trans) {

                while (!this.connectionState.compareAndSet(0, 1)) {
                    int st = this.connectionState.get();
                    if (st == 2 || st == 3) { // connected or disconnecting
                        return chainedResponse;
                    }
                    try {
                        this.transport.wait();
                    } catch (InterruptedException ie) {
                        throw new SmbException(ie.getMessage(), ie);
                    }
                }

                try {
                    trans.ensureConnected();

                    /*
                     * Session Setup And X Request / Response
                     */

                    if (log.isDebugEnabled()) {
                        log.debug("sessionSetup: " + this.credentials);
                    }

                    /*
                     * We explicitly set uid to 0 here to prevent a new
                     * SMB_COM_SESSION_SETUP_ANDX from having it's uid set to an
                     * old value when the session is re-established. Otherwise a
                     * "The parameter is incorrect" error can occur.
                     */
                    this.uid = 0;

                    // external hashes only fit the legacy session setup; refusing them before an NTLMSSP exchange starts
                    // keeps its failure away from the shared transport
                    if (this.credentials instanceof final NtlmPasswordAuthenticator npa && NtlmPasswordAuthenticator.hasExternalHashes(npa)
                            && (trans.isSMB2() || trans.hasCapability(SmbConstants.CAP_EXTENDED_SECURITY))) {
                        throw new SmbAuthException("Externally supplied password hashes cannot be used with extended security");
                    }

                    if (trans.isSMB2()) {
                        return sessionSetupSMB2(trans, this.targetDomain, (ServerMessageBlock2Request<?>) chained, chainedResponse);
                    }

                    sessionSetupSMB1(trans, this.targetDomain, (ServerMessageBlock) chained, (ServerMessageBlock) chainedResponse);
                    return chainedResponse;
                } catch (Exception se) {
                    log.debug("Session setup failed", se);
                    if (this.connectionState.compareAndSet(1, 0)) {
                        // only try to logoff if we have not completed the session setup, ignore errors from chained
                        // responses
                        logoff(true, true);
                    }
                    throw se;
                } finally {
                    trans.notifyAll();
                }
            }
        }
    }

    /**
     * @param trans
     * @param chain
     * @param andxResponse
     * @throws SmbException
     */
    @SuppressWarnings("unchecked")
    private <T extends CommonServerMessageBlock> T sessionSetupSMB2(SmbTransportImpl trans, final String tdomain,
            ServerMessageBlock2Request<?> chain, T andxResponse) throws CIFSException, GeneralSecurityException {
        final Smb2NegotiateResponse negoResp = (Smb2NegotiateResponse) trans.getNegotiateResponse();
        checkEncryptionAvailable(negoResp);
        Smb2SessionSetupRequest request = null;
        Smb2SessionSetupResponse response = null;
        SmbException ex = null;
        SSPContext ctx = null;
        byte[] token = negoResp.getSecurityBlob();
        final int securityMode =
                (negoResp.getSecurityMode() & Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED) != 0 || trans.isSigningEnforced()
                        ? Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED
                        : Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED;
        boolean anonymous = this.credentials.isAnonymous();
        long sessId = 0;

        boolean preauthIntegrity = negoResp.getSelectedDialect().atLeast(DialectVersion.SMB311);
        this.preauthIntegrityHash = preauthIntegrity ? trans.getPreauthIntegrityHash() : null;

        if (this.preauthIntegrityHash != null && log.isDebugEnabled()) {
            log.debug("Initial session preauth hash " + Hexdump.toHexString(this.preauthIntegrityHash));
        }

        while (true) {
            Subject s = this.credentials.getSubject();
            if (ctx == null) {
                ctx = createContext(trans, tdomain, negoResp, !anonymous, s);
            }
            token = createToken(ctx, token, s);

            if (token != null) {
                request = new Smb2SessionSetupRequest(this.getContext(), securityMode, negoResp.getCommonCapabilities(), 0, token);
                // here, messages are rejected with NOT_SUPPORTED if we start signing as soon as we can, wait until
                // session setup complete

                request.setSessionId(sessId);
                request.retainPayload();

                try {
                    response = trans.send(request, null, EnumSet.of(RequestParam.RETAIN_PAYLOAD));
                    sessId = response.getSessionId();
                } catch (SmbAuthException sae) {
                    throw sae;
                } catch (SmbException e) {
                    Smb2SessionSetupResponse sessResponse = request.getResponse();
                    if (e.getNtStatus() == NtStatus.NT_STATUS_INVALID_PARAMETER) {
                        // a relatively large range of samba versions has a bug causing
                        // an invalid parameter error when a SPNEGO MIC is in place and auth fails
                        throw new SmbAuthException("Login failed", e);
                    }
                    if (!sessResponse.isReceived() || sessResponse.isError() || sessResponse.getStatus() != NtStatus.NT_STATUS_SUCCESS
                            && sessResponse.getStatus() != NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED) {
                        throw e;
                    }
                    ex = e;
                    response = sessResponse;
                }

                if (!this.getConfig().isAllowGuestFallback() && response.isLoggedInAsGuest()
                        && (!this.credentials.isGuest() && !this.credentials.isAnonymous())) {
                    throw new SmbAuthException(NtStatus.NT_STATUS_LOGON_FAILURE);
                }
                if (!this.credentials.isAnonymous() && response.isLoggedInAsGuest()) {
                    anonymous = true;
                }

                if ((response.getSessionFlags() & Smb2SessionSetupResponse.SMB2_SESSION_FLAG_ENCRYPT_DATA) != 0) {
                    // The encryption context cannot be built yet: it is keyed on the session key, which is only
                    // available once the security context is established, and on the SMB 3.1.1 preauth hash, which
                    // still has to absorb this request. Both happen below.
                    this.encryptData = true;
                }

                if (preauthIntegrity) {
                    byte[] reqBytes = request.getRawPayload();
                    this.preauthIntegrityHash = trans.calculatePreauthHash(reqBytes, 0, reqBytes.length, this.preauthIntegrityHash);

                    if (response.getStatus() == NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED) {
                        byte[] respBytes = response.getRawPayload();
                        this.preauthIntegrityHash = trans.calculatePreauthHash(respBytes, 0, respBytes.length, this.preauthIntegrityHash);
                    }
                }

                token = response.getBlob();
                acceptSuccessWithoutToken(ctx, response.getStatus(), token);
            }

            if (ctx.isEstablished()) {
                log.debug("Context is established");
                setNetbiosName(ctx.getNetbiosName());
                byte[] sk = ctx.getSigningKey();
                if (sk != null) {
                    // session key is truncated to 16 bytes, right padded with 0 if shorter
                    byte[] key = new byte[16];
                    System.arraycopy(sk, 0, key, 0, Math.min(16, sk.length));
                    this.sessionKey = key;
                }

                setupEncryptionContext(negoResp, anonymous);

                boolean signed = response != null && response.isSigned();
                if (!anonymous && (isSignatureSetupRequired() || signed)) {
                    byte[] signingKey = ctx.getSigningKey();
                    if (signingKey != null && response != null) {
                        if (this.preauthIntegrityHash != null && log.isDebugEnabled()) {
                            log.debug("Final preauth integrity hash " + Hexdump.toHexString(this.preauthIntegrityHash));
                        }
                        // The signing algorithm comes from the SIGNING_CAPABILITIES context the server echoed, or
                        // is unset when it returned none - in which case AES-128-CMAC applies, exactly as before.
                        Smb2SigningDigest dgst = new Smb2SigningDigest(this.sessionKey, negoResp.getDialectRevision(),
                                this.preauthIntegrityHash, negoResp.getSelectedSigningAlgorithm());
                        // verify the server signature here, this is not done automatically as we don't set the
                        // request digest
                        // Ignore a missing signature for SMB < 3.0, as
                        // - the specification does not clearly require that (it does for SMB3+)
                        // - there seem to be server implementations (known: EMC Isilon) that do not sign the final
                        // response
                        if (negoResp.getSelectedDialect().atLeast(DialectVersion.SMB300) || response.isSigned()) {
                            response.setDigest(dgst);
                            byte[] payload = response.getRawPayload();
                            if (!response.verifySignature(payload, 0, payload.length)) {
                                throw new SmbException("Signature validation failed");
                            }
                        }
                        setDigest(dgst);
                    } else if (trans.getContext().getConfig().isSigningEnabled()) {
                        throw new SmbException("Signing enabled but no session key available");
                    }
                } else if (log.isDebugEnabled()) {
                    log.debug("No digest setup " + anonymous + " B " + isSignatureSetupRequired());
                }
                setSessionSetup(response);
                if (ex != null) {
                    throw ex;
                }
                return (T) (response != null ? response.getNextResponse() : null);
            }
        }
    }

    /** A server may report success without returning a security token. */
    private static void acceptSuccessWithoutToken(final SSPContext ctx, final int status, final byte[] token) {
        if (status == NtStatus.NT_STATUS_SUCCESS && (token == null || token.length == 0) && ctx instanceof final SpnegoContext spnego) {
            spnego.acceptWithoutToken();
        }
    }

    @SuppressWarnings("removal")
    private static byte[] createToken(final SSPContext ctx, final byte[] token, Subject s) throws CIFSException {
        if (s != null) {
            try {
                return Subject.doAs(s,
                        (PrivilegedExceptionAction<byte[]>) () -> ctx.initSecContext(token, 0, token == null ? 0 : token.length));
            } catch (PrivilegedActionException e) {
                if (e.getException() instanceof SmbException) {
                    throw (SmbException) e.getException();
                }
                throw new SmbException("Unexpected exception during context initialization", e);
            }
        }
        return ctx.initSecContext(token, 0, token == null ? 0 : token.length);
    }

    /**
     * @param trans
     * @param tdomain
     * @param negoResp
     * @param ctx
     * @param doSigning
     * @param s
     * @return
     * @throws SmbException
     */
    @SuppressWarnings("removal")
    protected SSPContext createContext(SmbTransportImpl trans, final String tdomain, final Smb2NegotiateResponse negoResp,
            final boolean doSigning, Subject s) throws SmbException {

        String host = getTargetHost();
        if (host == null) {
            host = trans.getRemoteAddress().getHostAddress();
            try {
                host = trans.getRemoteAddress().getHostName();
            } catch (Exception e) {
                log.debug("Failed to resolve host name", e);
            }
        }

        if (log.isDebugEnabled()) {
            log.debug("Remote host is " + host);
        }

        if (s == null) {
            return this.credentials.createContext(getContext(), tdomain, host, negoResp.getSecurityBlob(), doSigning);
        }

        try {
            final String hostName = host;
            return Subject.doAs(s, (PrivilegedExceptionAction<SSPContext>) () -> getCredentials().createContext(getContext(), tdomain,
                    hostName, negoResp.getSecurityBlob(), doSigning));
        } catch (PrivilegedActionException e) {
            if (e.getException() instanceof SmbException) {
                throw (SmbException) e.getException();
            }
            throw new SmbException("Unexpected exception during context initialization", e);
        }
    }

    /**
     * @param request
     * @param response
     * @param params
     * @return
     * @throws CIFSException
     */
    @SuppressWarnings("unchecked")
    private <T extends CommonServerMessageBlock> T reauthenticate(SmbTransportImpl trans, final String tdomain,
            CommonServerMessageBlockRequest chain, T andxResponse, Set<RequestParam> params) throws CIFSException {
        SmbException ex = null;
        Smb2SessionSetupResponse response = null;
        Smb2NegotiateResponse negoResp = (Smb2NegotiateResponse) trans.getNegotiateResponse();
        byte[] token = negoResp.getSecurityBlob();
        final int securityMode = negoResp.getSecurityMode();
        boolean anonymous = this.credentials.isAnonymous();
        final boolean doSigning = securityMode != 0 && !anonymous;
        long newSessId = 0;
        long curSessId = this.sessionId;

        // Reauthentication is a fresh authentication sequence: for SMB 3.1.1 the preauth hash restarts from the
        // connection hash and absorbs the new session setup exchange, exactly as it does for the initial setup.
        // Without this the keys derived below would come from a hash the server no longer has.
        final boolean preauthIntegrity = negoResp.getSelectedDialect().atLeast(DialectVersion.SMB311);
        this.preauthIntegrityHash = preauthIntegrity ? trans.getPreauthIntegrityHash() : null;

        synchronized (trans) {
            this.credentials.refresh();
            Subject s = this.credentials.getSubject();
            SSPContext ctx = createContext(trans, tdomain, negoResp, doSigning, s);
            while (true) {
                token = createToken(ctx, token, s);

                if (token != null) {
                    Smb2SessionSetupRequest request = new Smb2SessionSetupRequest(getContext(), negoResp.getSecurityMode(),
                            negoResp.getCommonCapabilities(), curSessId, token);

                    // A session setup is always sent in the clear, and doSend decides on the head of the chain.
                    // Compounding a request that must be encrypted onto it would put that request on the wire in
                    // cleartext, so it is sent separately below instead.
                    final boolean chainMustBeEncrypted =
                            chain instanceof final ServerMessageBlock2 chainMsg && (isEncryptionMandatory() || chainMsg.isEncrypt());
                    if (chain != null && !chainMustBeEncrypted) {
                        request.chain((ServerMessageBlock2) chain);
                    }

                    request.setDigest(this.digest);
                    request.setSessionId(curSessId);
                    request.retainPayload();

                    try {
                        response = trans.send(request, null, EnumSet.of(RequestParam.RETAIN_PAYLOAD));
                        newSessId = response.getSessionId();

                        if (newSessId != curSessId) {
                            throw new SmbAuthException("Server did not reauthenticate after expiration");
                        }
                    } catch (SmbAuthException sae) {
                        throw sae;
                    } catch (SmbException e) {
                        Smb2SessionSetupResponse sessResponse = request.getResponse();
                        if (!sessResponse.isReceived() || sessResponse.isError() || sessResponse.getStatus() != NtStatus.NT_STATUS_SUCCESS
                                && sessResponse.getStatus() != NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED) {
                            throw e;
                        }
                        ex = e;
                        response = sessResponse;
                    }

                    if (!this.getConfig().isAllowGuestFallback() && response.isLoggedInAsGuest()
                            && (!this.credentials.isGuest() && !this.credentials.isAnonymous())) {
                        throw new SmbAuthException(NtStatus.NT_STATUS_LOGON_FAILURE);
                    }
                    if (!this.credentials.isAnonymous() && response.isLoggedInAsGuest()) {
                        anonymous = true;
                    }

                    if (preauthIntegrity) {
                        final byte[] reqBytes = request.getRawPayload();
                        this.preauthIntegrityHash = trans.calculatePreauthHash(reqBytes, 0, reqBytes.length, this.preauthIntegrityHash);

                        if (response.getStatus() == NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED) {
                            final byte[] respBytes = response.getRawPayload();
                            this.preauthIntegrityHash =
                                    trans.calculatePreauthHash(respBytes, 0, respBytes.length, this.preauthIntegrityHash);
                        }
                    }

                    if (request.getDigest() != null) {
                        /* success - install the signing digest */
                        log.debug("Setting digest");
                        setDigest(request.getDigest());
                    }

                    token = response.getBlob();
                    acceptSuccessWithoutToken(ctx, response.getStatus(), token);
                }

                if (ex != null) {
                    throw ex;
                }

                if (ctx.isEstablished()) {
                    // The server derives fresh keys from the new session key (MS-SMB2 3.3.5.5.3), so a retained
                    // encryption context would no longer match on either side.
                    final byte[] sk = ctx.getSigningKey();
                    if (sk != null) {
                        final byte[] key = new byte[16];
                        System.arraycopy(sk, 0, key, 0, Math.min(16, sk.length));
                        this.sessionKey = key;
                    }
                    if (this.encryptionContext != null) {
                        this.encryptionContext = null;
                        setupEncryptionContext(negoResp, anonymous);
                    }

                    setSessionSetup(response);
                    @SuppressWarnings("cast")
                    CommonServerMessageBlockResponse cresp = response != null ? response.getNextResponse() : null;
                    if (cresp != null && cresp.isReceived()) {
                        return (T) cresp;
                    }
                    if (chain != null) {
                        return this.transport.send(chain, null, params);
                    }
                    return null;
                }
            }
        }
    }

    @Override
    @SuppressWarnings("unchecked")
    public void reauthenticate() throws CIFSException {
        try (SmbTransportImpl trans = getTransport()) {
            reauthenticate(trans, this.targetDomain, null, null, Collections.EMPTY_SET);
        }
    }

    /*
     * The reply that completes the first logon of a connection is the first one the server signs, and with SPNEGO the key
     * is only established by what that reply carries, so it is verified here rather than as it is received.
     */
    private void verifyFirstSignedReply(final SmbTransportImpl trans, final SMB1SigningDigest digest,
            final SmbComSessionSetupAndXResponse response) throws SmbException {
        final byte[] reply = response.getRawPayload();
        if (reply == null || !trans.isSmb1SigningHeld()) {
            return;
        }
        // the request that the reply answers took sequence number 0
        response.setSignSeq(1);
        if (digest.verify(reply, 0, reply.length, 0, response)) {
            try {
                trans.disconnect(true);
            } catch (final IOException e) {
                log.debug("Failed to disconnect transport", e);
            }
            setUid(0);
            throw new SMBSignatureValidationException("Signature verification failed.");
        }
    }

    /**
     * The reply that completes a login has to have verified. The transport lets one through that did not when its status
     * asks for more processing, as a reply in the middle of a login may.
     */
    private static void checkLoginReplyVerified(final SmbComSessionSetupAndXResponse response) throws SMBSignatureValidationException {
        if (response.isVerifyFailed()) {
            throw new SMBSignatureValidationException("Signature verification failed.");
        }
    }

    /**
     * @param trans
     * @param andx
     * @param andxResponse
     */
    @SuppressWarnings("removal")
    private void sessionSetupSMB1(final SmbTransportImpl trans, final String tdomain, ServerMessageBlock andx,
            ServerMessageBlock andxResponse) throws CIFSException, GeneralSecurityException {
        SmbException ex = null;
        SmbComSessionSetupAndX request = null;
        SmbComSessionSetupAndXResponse response = null;
        SSPContext ctx = null;
        byte[] token = {};
        int state = 10;
        final SmbComNegotiateResponse negoResp = (SmbComNegotiateResponse) trans.getNegotiateResponse();
        boolean anonymous = this.credentials.isAnonymous();
        do {
            switch (state) {
            case 10: /* NTLM */

                if (trans.hasCapability(SmbConstants.CAP_EXTENDED_SECURITY)) {
                    log.debug("Extended security negotiated");
                    state = 20; /* NTLMSSP */
                    break;
                }
                if (getContext().getConfig().isForceExtendedSecurity()) {
                    throw new SmbException("Server does not supported extended security");
                }

                log.debug("Performing legacy session setup");
                if (!(this.credentials instanceof NtlmPasswordAuthenticator npa)) {
                    throw new SmbAuthException("Incompatible credentials");
                }

                request = new SmbComSessionSetupAndX(this.getContext(), negoResp, andx, getCredentials());
                // if the connection already has a digest set up this needs to be used
                request.setDigest(getDigest());
                response = new SmbComSessionSetupAndXResponse(getContext().getConfig(), andxResponse);
                response.setExtendedSecurity(false);

                /*
                 * Create SMB signature digest if necessary
                 * Only the first SMB_COM_SESSION_SETUP_ANX with non-null or
                 * blank password initializes signing.
                 */
                if (!anonymous && isSignatureSetupRequired()) {
                    if (isExternalAuth(getContext(), npa)) {
                        /*
                         * preauthentication
                         */
                        try (SmbSessionImpl smbSession =
                                trans.getSmbSession(getContext().withDefaultCredentials(), this.targetHost, this.targetDomain);
                                SmbTreeImpl t = smbSession.getSmbTree(getContext().getConfig().getLogonShare(), null)) {
                            t.treeConnect(null, null);
                        }
                    } else {
                        log.debug("Initialize signing");
                        byte[] signingKey = npa.getSigningKey(getContext(), negoResp.getServerData().encryptionKey);
                        if (signingKey == null) {
                            throw new SmbException("Need a signature key but the server did not provide one");
                        }
                        request.setDigest(new SMB1SigningDigest(signingKey, false));
                    }
                }

                try {
                    trans.send(request, response);
                } catch (SmbAuthException sae) {
                    throw sae;
                } catch (SmbException se) {
                    ex = se;
                }

                if (!this.getConfig().isAllowGuestFallback() && response.isLoggedInAsGuest()
                        && negoResp.getServerData().security != SmbConstants.SECURITY_SHARE
                        && (!this.credentials.isGuest() && !this.credentials.isAnonymous())) {
                    throw new SmbAuthException(NtStatus.NT_STATUS_LOGON_FAILURE);
                }
                if (!this.credentials.isAnonymous() && response.isLoggedInAsGuest()) {
                    anonymous = true;
                }

                if (ex != null) {
                    throw ex;
                }
                checkLoginReplyVerified(response);

                setUid(response.getUid());

                if (request.getDigest() != null) {
                    /* success - install the signing digest */
                    setDigest(request.getDigest());
                } else if (!anonymous && isSignatureSetupRequired()) {
                    throw new SmbException("Signing required but no session key available");
                }

                setSessionSetup(response);
                state = 0;
                break;
            case 20: /* NTLMSSP */
                Subject s = this.credentials.getSubject();
                final boolean doSigning = !anonymous && (negoResp.getNegotiatedFlags2() & SmbConstants.FLAGS2_SECURITY_SIGNATURES) != 0;
                final byte[] curToken = token;
                if (ctx == null) {
                    String host = this.getTargetHost();
                    if (host == null) {
                        host = trans.getRemoteAddress().getHostAddress();
                        try {
                            host = trans.getRemoteAddress().getHostName();
                        } catch (Exception e) {
                            log.debug("Failed to resolve host name", e);
                        }
                    }

                    if (log.isDebugEnabled()) {
                        log.debug("Remote host is " + host);
                    }

                    if (s == null) {
                        ctx = this.credentials.createContext(getContext(), tdomain, host, negoResp.getServerData().encryptionKey,
                                doSigning);
                    } else {
                        try {
                            final String hostName = host;
                            ctx = Subject.doAs(s, (PrivilegedExceptionAction<SSPContext>) () -> getCredentials().createContext(getContext(),
                                    tdomain, hostName, negoResp.getServerData().encryptionKey, doSigning));
                        } catch (PrivilegedActionException e) {
                            if (e.getException() instanceof SmbException) {
                                throw (SmbException) e.getException();
                            }
                            throw new SmbException("Unexpected exception during context initialization", e);
                        }
                    }
                }

                final SSPContext curCtx = ctx;

                if (log.isTraceEnabled()) {
                    log.trace(ctx.toString());
                }

                try {
                    if (s != null) {
                        try {
                            token = Subject.doAs(s, (PrivilegedExceptionAction<byte[]>) () -> curCtx.initSecContext(curToken, 0,
                                    curToken == null ? 0 : curToken.length));
                        } catch (PrivilegedActionException e) {
                            if (e.getException() instanceof SmbException)

                            {
                                throw (SmbException) e.getException();
                            }
                            throw new SmbException("Unexpected exception during context initialization", e);
                        }
                    } else {
                        token = ctx.initSecContext(token, 0, token == null ? 0 : token.length);
                    }
                } catch (SmbException se) {
                    /*
                     * We must close the transport or the server will be expecting a
                     * Type3Message. Otherwise, when we send a Type1Message it will return
                     * "Invalid parameter".
                     */
                    try {
                        log.warn("Exception during SSP authentication", se);
                        trans.disconnect(true);
                    } catch (IOException ioe) {
                        log.debug("Disconnect failed");
                    }
                    setUid(0);
                    throw se;
                }

                if (token != null) {
                    request = new SmbComSessionSetupAndX(this.getContext(), negoResp, null, token);
                    // if the connection already has a digest set up this needs to be used
                    request.setDigest(getDigest());
                    if (doSigning && ctx.isEstablished() && isSignatureSetupRequired()) {
                        byte[] signingKey = ctx.getSigningKey();
                        if (signingKey != null) {
                            request.setDigest(new SMB1SigningDigest(signingKey));
                        }
                        this.sessionKey = signingKey;
                    } else {
                        log.trace("Not yet initializing signing");
                    }

                    response = new SmbComSessionSetupAndXResponse(getContext().getConfig(), null);
                    response.setExtendedSecurity(true);
                    request.setUid(getUid());
                    setUid(0);
                    if (request.getDigest() == null) {
                        // the key may be known only once this reply has been read, which is when it can be verified
                        response.retainPayload();
                    }

                    try {
                        trans.send(request, response);
                    } catch (SmbAuthException sae) {
                        throw sae;
                    } catch (SmbException se) {
                        ex = se;
                        if (se.getNtStatus() == NtStatus.NT_STATUS_INVALID_PARAMETER) {
                            // a relatively large range of samba versions has a bug causing
                            // an invalid parameter error when a SPNEGO MIC is in place and auth fails
                            ex = new SmbAuthException("Login failed", se);
                        }
                        /*
                         * Apparently once a successful NTLMSSP login occurs, the
                         * server will return "Access denied" even if a logoff is
                         * sent. Unfortunately calling disconnect() doesn't always
                         * actually shutdown the connection before other threads
                         * have committed themselves (e.g. InterruptTest example).
                         */
                        try {
                            trans.disconnect(true);
                        } catch (Exception e) {
                            log.debug("Failed to disconnect transport", e);
                        }
                    }

                    if (!getConfig().isAllowGuestFallback() && response.isLoggedInAsGuest()
                            && (!this.credentials.isGuest() && !this.credentials.isAnonymous())) {
                        throw new SmbAuthException(NtStatus.NT_STATUS_LOGON_FAILURE);
                    }
                    if (!this.credentials.isAnonymous() && response.isLoggedInAsGuest()) {
                        anonymous = true;
                    }

                    if (ex != null) {
                        throw ex;
                    }

                    setUid(response.getUid());

                    if (request.getDigest() != null) {
                        /* success - install the signing digest */
                        log.debug("Setting digest");
                        setDigest(request.getDigest());
                    }

                    token = response.getBlob();
                    acceptSuccessWithoutToken(ctx, response.getErrorCode(), token);
                }

                if (ctx.isEstablished()) {
                    if (response != null) {
                        checkLoginReplyVerified(response);
                    }
                    log.debug("Context is established");
                    setNetbiosName(ctx.getNetbiosName());
                    this.sessionKey = ctx.getSigningKey();
                    if (request != null && request.getDigest() != null) {
                        /* success - install the signing digest */
                        setDigest(request.getDigest());
                    } else if (!anonymous && isSignatureSetupRequired()) {
                        byte[] signingKey = ctx.getSigningKey();
                        if (signingKey != null && response != null) {
                            final SMB1SigningDigest digest = new SMB1SigningDigest(signingKey, 2);
                            verifyFirstSignedReply(trans, digest, response);
                            setDigest(digest);
                        } else if (trans.getContext().getConfig().isSigningEnabled()) {
                            throw new SmbException("Signing required but no session key available");
                        }
                        this.sessionKey = signingKey;
                    }
                    setSessionSetup(response);
                    state = 0;
                    break;
                }
                break;
            default:
                throw new SmbException("Unexpected session setup state: " + state);

            }
        } while (state != 0);
    }

    @SuppressWarnings("deprecation")
    private static boolean isExternalAuth(CIFSContext tc, NtlmPasswordAuthenticator npa) {
        return npa instanceof org.codelibs.jcifs.smb.impl.NtlmPasswordAuthentication
                && ((NtlmPasswordAuthentication) npa).areHashesExternal() && tc.getConfig().getDefaultPassword() != null;
    }

    boolean logoff(boolean inError, boolean inUse) {
        boolean wasInUse = false;
        try (SmbTransportImpl trans = getTransport()) {
            synchronized (trans) {
                if (!this.connectionState.compareAndSet(2, 3)) { // not-connected
                    return false;
                }

                if (log.isDebugEnabled()) {
                    log.debug("Logging off session on " + trans);
                }

                this.netbiosName = null;

                synchronized (this.trees) {
                    long us = this.usageCount.get();
                    if ((inUse ? us != 1 : us > 0)) {
                        log.warn("Logging off session while still in use " + this + ":" + this.trees);
                        wasInUse = true;
                    }

                    for (SmbTreeImpl t : this.trees) {
                        try {
                            log.debug("Disconnect tree on logoff");
                            wasInUse |= t.treeDisconnect(inError, false);
                        } catch (Exception e) {
                            log.warn("Failed to disconnect tree " + t, e);
                        }
                    }
                }

                if (!inError && trans.isSMB2()) {
                    Smb2LogoffRequest request = new Smb2LogoffRequest(getConfig());
                    request.setSessionId(this.sessionId);
                    if (isEncryptionMandatory()) {
                        // This request does not go through send(), so the marker has to be applied here. On an
                        // encrypted session every message after session setup must be encrypted, and an encrypted
                        // message is not signed. A client that requires encryption encrypts this too, whether or
                        // not the server asked for it.
                        request.setEncrypt(true);
                    } else {
                        request.setDigest(getDigest());
                    }
                    try {
                        this.transport.send(request.ignoreDisconnect(), null);
                    } catch (SmbException se) {
                        log.debug("Smb2LogoffRequest failed", se);
                    }
                } else if (!inError) {
                    boolean shareSecurity = ((SmbComNegotiateResponse) trans.getNegotiateResponse())
                            .getServerData().security == SmbConstants.SECURITY_SHARE;
                    if (!shareSecurity) {
                        SmbComLogoffAndX request = new SmbComLogoffAndX(getConfig(), null);
                        request.setDigest(getDigest());
                        request.setUid(getUid());
                        try {
                            this.transport.send(request, new SmbComBlankResponse(getConfig()));
                        } catch (SmbException se) {
                            log.debug("SmbComLogoffAndX failed", se);
                        }
                        this.uid = 0;
                    }
                }

            }
        } catch (SmbException e) {
            log.warn("Error in logoff", e);
        } finally {
            this.connectionState.set(0);
            this.digest = null;
            this.transport.unregisterSessionId(this.sessionId);
            // The handles are gone with the session, and holding them here would keep them alive for the life of
            // the connection.
            this.opens.clear();
            this.encryptionContext = null;
            this.encryptData = false;
            this.transport.notifyAll();
        }
        return wasInUse;
    }

    /**
     * @return this session's server-assigned id, zero until it has authenticated
     */
    long getSessionId() {
        return this.sessionId;
    }

    /**
     * Adds an open to this session's open table so a break naming it can be resolved.
     *
     * @param fileId the 16 byte file id the server assigned the open
     * @param handle the open
     */
    void registerOpen(final byte[] fileId, final SmbFileHandleImpl handle) {
        if (fileId != null) {
            // Held weakly: an application that drops a handle without closing it should still have it collected and
            // its "not properly closed" warning raised, rather than being kept alive here until the session ends.
            this.opens.put(ByteBuffer.wrap(fileId.clone()), new WeakReference<>(handle));
        }
    }

    /**
     * Removes an open from this session's open table.
     *
     * @param fileId the 16 byte file id the open was registered under
     */
    void unregisterOpen(final byte[] fileId) {
        if (fileId != null) {
            this.opens.remove(ByteBuffer.wrap(fileId));
        }
    }

    /**
     * Finds an open of this session by its file id.
     *
     * @param fileId the file id named by a break notification
     * @return the open, or null if this session has no such open
     */
    SmbFileHandleImpl getOpen(final byte[] fileId) {
        if (fileId == null) {
            return null;
        }
        final ByteBuffer key = ByteBuffer.wrap(fileId);
        final WeakReference<SmbFileHandleImpl> reference = this.opens.get(key);
        if (reference == null) {
            return null;
        }
        final SmbFileHandleImpl open = reference.get();
        if (open == null) {
            this.opens.remove(key, reference);
        }
        return open;
    }

    @Override
    public String toString() {
        return "SmbSession[credentials=" + this.transportContext.getCredentials() + ",targetHost=" + this.targetHost + ",targetDomain="
                + this.targetDomain + ",uid=" + this.uid + ",connectionState=" + this.connectionState + ",usage=" + this.usageCount.get()
                + "]";
    }

    void setUid(int uid) {
        this.uid = uid;
    }

    void setSessionSetup(Smb2SessionSetupResponse response) {
        this.extendedSecurity = true;
        this.connectionState.set(2);
        final long previousSessionId = this.sessionId;
        this.sessionId = response.getSessionId();
        // Index the session so the receive thread can resolve its keys from an inbound transform header.
        // Reauthentication yields a new id, so the previous entry has to go.
        if (previousSessionId != this.sessionId) {
            this.transport.unregisterSessionId(previousSessionId);
        }
        this.transport.registerSessionId(this.sessionId, this);
    }

    void setSessionSetup(SmbComSessionSetupAndXResponse response) {
        this.extendedSecurity = response.isExtendedSecurity();
        this.connectionState.set(2);
    }

    void setNetbiosName(String netbiosName) {
        this.netbiosName = netbiosName;
    }

    /**
     * @return the context this session is attached to
     */
    @Override
    public CIFSContext getContext() {
        return this.transport.getContext();
    }

    /**
     * @return the transport this session is attached to
     */
    @Override
    public SmbTransportImpl getTransport() {
        return this.transport.acquire();
    }

    /**
     * @return this session's UID
     */
    public int getUid() {
        return this.uid;
    }

    /**
     * @return this session's expiration time
     */
    public Long getExpiration() {
        return this.expiration > 0 ? this.expiration : null;
    }

    /**
     * @return this session's credentials
     */
    public CredentialsInternal getCredentials() {
        return this.credentials;
    }

    /**
     * @return whether the session is connected
     */
    public boolean isConnected() {
        return !this.transport.isDisconnected() && this.connectionState.get() == 2;
    }

    /**
     * @return whether the session has been lost
     */
    public boolean isFailed() {
        return this.transport.isFailed();
    }

    /**
     * Builds the SMB3 encryption context once the session key and the final preauth hash are known.
     *
     * <p>
     * The context is created whenever the connection negotiated encryption, not only when the server demanded it for
     * the whole session: a share can require encryption on its own (SMB2_SHAREFLAG_ENCRYPT_DATA) while the session
     * flag is clear.
     * </p>
     */
    private void setupEncryptionContext(final Smb2NegotiateResponse negoResp, final boolean anonymous) throws CIFSException {
        if (this.encryptionContext != null || !negoResp.isEncryptionSupported()) {
            if (isEncryptionMandatory() && this.encryptionContext == null) {
                throw encryptionFailure("Encryption is required but not available for the negotiated dialect", null);
            }
            return;
        }

        if (this.sessionKey == null || anonymous) {
            // Anonymous and guest sessions have no key material to derive from.
            if (isEncryptionMandatory()) {
                throw encryptionFailure("Encryption is required but no session key is available", null);
            }
            return;
        }

        try (SmbTransportImpl trans = getTransport()) {
            this.encryptionContext = trans.createEncryptionContext(this.sessionKey, this.preauthIntegrityHash);
        } catch (final CIFSException e) {
            if (isEncryptionMandatory()) {
                throw encryptionFailure("Failed to setup required encryption", e);
            }
            log.debug("Failed to setup optional encryption context", e);
        }
    }

    /**
     * Whether every message on this session after session setup must be encrypted, because the server demanded it
     * (SMB2_SESSION_FLAG_ENCRYPT_DATA) or because this client is configured to require it.
     */
    private boolean isEncryptionMandatory() {
        return this.encryptData || getConfig().isEncryptionRequired();
    }

    /**
     * Builds the failure for a session that must be encrypted and cannot be.
     *
     * <p>
     * A client that requires encryption by configuration fails with {@link SmbUnsupportedOperationException}: nothing
     * is wrong with the credentials, and an {@link SmbAuthException} would send the caller through its authentication
     * retry as if it were. When only the server demanded encryption the long-standing {@link SmbAuthException} is kept.
     * </p>
     */
    private SmbException encryptionFailure(final String message, final Throwable cause) {
        if (getConfig().isEncryptionRequired()) {
            final SmbUnsupportedOperationException e = new SmbUnsupportedOperationException(message);
            if (cause != null) {
                e.initCause(cause);
            }
            return e;
        }
        return cause != null ? new SmbAuthException(message, cause) : new SmbAuthException(message);
    }

    /**
     * Refuses to start a logon that could not end in an encrypted session. Session setup itself always travels in
     * the clear, so this is not what protects the credentials; it spares the server a session that is torn down
     * again, and gives a failure that names the cause rather than one that surfaces after the logon.
     */
    private void checkEncryptionAvailable(final Smb2NegotiateResponse negoResp) throws SmbException {
        if (!getConfig().isEncryptionRequired()) {
            return;
        }
        if (!negoResp.isEncryptionSupported()) {
            throw encryptionFailure("Encryption is required but not available for the negotiated dialect", null);
        }
        if (this.credentials.isAnonymous()) {
            throw encryptionFailure("Encryption is required but anonymous sessions have no key to derive it from", null);
        }
    }

    /**
     * Whether the server requires every message on this session to be encrypted
     * (SMB2_SESSION_FLAG_ENCRYPT_DATA). A share can require encryption on its own without this being set.
     *
     * @return whether the whole session is encrypted
     */
    boolean isEncryptData() {
        return this.encryptData;
    }

    /**
     * @return whether encryption is enabled for this session
     */
    public boolean isEncryptionEnabled() {
        return this.encryptionContext != null;
    }

    /**
     * @return the encryption context for this session, or null if encryption is not enabled
     */
    public Smb2EncryptionContext getEncryptionContext() {
        return this.encryptionContext;
    }

}
