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
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.DfsReferralData;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.RuntimeCIFSException;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.SmbTree;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockResponse;
import org.codelibs.jcifs.smb.internal.RequestWithPath;
import org.codelibs.jcifs.smb.internal.SmbNegotiationResponse;
import org.codelibs.jcifs.smb.internal.TreeConnectResponse;
import org.codelibs.jcifs.smb.internal.smb2.tree.Smb2TreeConnectResponse;
import org.codelibs.jcifs.smb.internal.smb1.ServerMessageBlock;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComBlankResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComNegotiateResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComTreeConnectAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComTreeConnectAndXResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComTreeDisconnect;
import org.codelibs.jcifs.smb.internal.smb1.trans.SmbComTransaction;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2FindFirst2;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2FindFirst2Response;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.Smb2IoctlRequest;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.Smb2IoctlResponse;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.ValidateNegotiateInfoRequest;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.ValidateNegotiateInfoResponse;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateRequest;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateResponse;
import org.codelibs.jcifs.smb.internal.smb2.tree.Smb2TreeConnectRequest;
import org.codelibs.jcifs.smb.internal.smb2.tree.Smb2TreeDisconnectRequest;
import org.codelibs.jcifs.smb.util.SmbUpcase;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

class SmbTreeImpl implements SmbTreeInternal {

    private static final int VALIDATE_NEGOTIATE_RESPONSE_SIZE = 24;
    private static final int NT_STATUS_USER_SESSION_DELETED = 0xC0000203;
    private static final int NT_STATUS_NETWORK_SESSION_EXPIRED = 0xC000035C;

    private static final Logger log = LoggerFactory.getLogger(SmbTreeImpl.class);

    private static AtomicLong TREE_CONN_COUNTER = new AtomicLong();

    /*
     * 0 - not connected
     * 1 - connecting
     * 2 - connected
     * 3 - disconnecting
     */
    private final AtomicInteger connectionState = new AtomicInteger();

    private final String share;
    private final String service0;
    private final SmbSessionImpl session;

    private volatile int tid = -1;
    private volatile String service = "?????";
    private volatile boolean inDfs, inDomainDfs;
    /** Whether the server requires encryption for every message on this share (SMB2_SHAREFLAG_ENCRYPT_DATA). */
    private volatile boolean encryptData;
    private volatile long treeNum; // used by SmbFile.isOpen

    private final AtomicLong usageCount = new AtomicLong(0);
    private final AtomicBoolean sessionAcquired = new AtomicBoolean(true);

    private final boolean traceResource;
    private final List<StackTraceElement[]> acquires;
    private final List<StackTraceElement[]> releases;

    private final Map<String, DfsReferralData> treeReferrals = new ConcurrentHashMap<>();

    SmbTreeImpl(final SmbSessionImpl session, final String share, final String service) {
        this.session = session.acquire();
        this.share = session.getConfig().isPreserveShareCase() ? share : SmbUpcase.toUpperCase(share);
        if (service != null && !service.startsWith("??")) {
            this.service = service;
        }
        this.service0 = this.service;

        this.traceResource = this.session.getConfig().isTraceResourceUsage();
        if (this.traceResource) {
            this.acquires = new LinkedList<>();
            this.releases = new LinkedList<>();
        } else {
            this.acquires = null;
            this.releases = null;
        }
    }

    boolean matches(final String shr, final String servc) {
        return SmbUpcase.equalNames(this.share, shr) && (servc == null || servc.startsWith("??") || this.service.equalsIgnoreCase(servc));
    }

    @Override
    public boolean equals(final Object obj) {
        if (obj instanceof final SmbTreeImpl tree) {
            return matches(tree.share, tree.service);
        }
        return false;
    }

    public SmbTreeImpl acquire() {
        return acquire(true);
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.SmbTree#unwrap(java.lang.Class)
     */
    @SuppressWarnings("unchecked")
    @Override
    public <T extends SmbTree> T unwrap(final Class<T> type) {
        if (type.isAssignableFrom(this.getClass())) {
            return (T) this;
        }
        throw new ClassCastException();
    }

    /**
     * @param track
     * @return tree with increased usage count
     */
    public SmbTreeImpl acquire(final boolean track) {
        final long usage = this.usageCount.incrementAndGet();
        if (log.isTraceEnabled()) {
            log.trace("Acquire tree " + usage + " " + this);
        }

        if (track && this.traceResource) {
            synchronized (this.acquires) {
                this.acquires.add(truncateTrace(Thread.currentThread().getStackTrace()));
            }
        }

        if (usage == 1) {
            synchronized (this) {
                if (this.sessionAcquired.compareAndSet(false, true)) {
                    log.debug("Reacquire session");
                    this.session.acquire();
                }
            }
        }
        return this;
    }

    /**
     * {@inheritDoc}
     *
     * @see java.lang.AutoCloseable#close()
     */
    @Override
    public void close() {
        release(false);
    }

    public void release() {
        release(true);
    }

    /**
     * @param track
     */
    public void release(final boolean track) {
        final long usage = this.usageCount.decrementAndGet();
        if (log.isTraceEnabled()) {
            log.trace("Release tree " + usage + " " + this);
        }

        if (track && this.traceResource) {
            synchronized (this.releases) {
                this.releases.add(truncateTrace(Thread.currentThread().getStackTrace()));
            }
        }

        if (usage == 0) {
            synchronized (this) {
                log.debug("Usage dropped to zero, release session");
                if (this.sessionAcquired.compareAndSet(true, false)) {
                    this.session.release();
                }
            }
        } else if (usage < 0) {
            log.error("Usage count dropped below zero " + this);
            dumpResource();
            throw new RuntimeCIFSException("Usage count dropped below zero");
        }
    }

    /**
     * @param stackTrace
     * @return
     */
    private static StackTraceElement[] truncateTrace(final StackTraceElement[] stackTrace) {

        int s = 2;
        int e = stackTrace.length;

        for (int i = s; i < e; i++) {
            final StackTraceElement se = stackTrace[i];

            if (i == s && SmbTreeImpl.class.getName().equals(se.getClassName()) && "close".equals(se.getMethodName())) {
                s++;
                continue;
            }

            if (se.getClassName().startsWith("org.junit.runners.")) {
                e = i - 4;
                break;
            }
        }

        final StackTraceElement[] res = new StackTraceElement[e - s];
        System.arraycopy(stackTrace, s, res, 0, e - s);
        return res;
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
            log.warn("Tree was not properly released");
        }
    }

    /**
     *
     * @return whether the tree is connected
     */
    public boolean isConnected() {
        return this.tid != -1 && this.session.isConnected() && this.connectionState.get() == 2;
    }

    /**
     * @return the type of this tree
     */
    public int getTreeType() {
        final String connectedService = getService();
        if ("LPT1:".equals(connectedService)) {
            return SmbConstants.TYPE_PRINTER;
        }
        if ("COMM".equals(connectedService)) {
            return SmbConstants.TYPE_COMM;
        }
        return SmbConstants.TYPE_SHARE;
    }

    /**
     * @return the service
     */
    public String getService() {
        return this.service;
    }

    /**
     * @return the share
     */
    public String getShare() {
        return this.share;
    }

    /**
     * @return whether this is a DFS share
     */
    public boolean isDfs() {
        return this.inDfs;
    }

    /**
     *
     */
    void markDomainDfs() {
        this.inDomainDfs = true;
    }

    /**
     * @return whether this tree was accessed using domain DFS
     */
    public boolean isInDomainDfs() {
        return this.inDomainDfs;
    }

    /**
     * @param referral
     * @param path
     */
    public void setTreeReferral(final DfsReferralData referral, final String path) {
        if (referral.getLink() != null) {
            log.debug("Mapping tree referral [{}] with link [{}]", referral, referral.getLink());
            this.treeReferrals.put(referral.getLink(), referral);
        }
        if (path != null) {
            log.debug("Mapping tree referral [{}] with path [{}]", referral, path);
            this.treeReferrals.put(path, referral);
        }
    }

    /**
     * Looks up the referral covering the given UNC path.
     *
     * The keys of this map are UNC paths, so a match has to end on a path element boundary: a referral for
     * {@code \\reports} covers {@code \\reports\\q1.xlsx} but not {@code \\reports2024\\q1.xlsx}. Candidates are tried
     * from the most specific one up, so a referral for a nested link wins over the one for its parent, and the
     * whole tree referral - keyed by a lone separator - is the last candidate. This mirrors how
     * {@code DfsImpl} walks up its own link cache.
     *
     * @param path
     *            UNC path to look up
     * @return the treeReferral, or {@code null} if no referral covers the path
     */
    public DfsReferralData getTreeReferral(final String path) {
        if (path == null || path.isEmpty()) {
            return null;
        }
        log.debug("Finding tree referral for path [{}]", path);
        for (int end = path.length(); end > 0;) {
            final DfsReferralData referral = this.treeReferrals.get(path.substring(0, end));
            if (referral != null) {
                log.debug("Found tree referral [{}] for path [{}]", referral, path);
                return referral;
            }
            if (end == 1) {
                break;
            }
            final int sep = path.lastIndexOf('\\', end - 1);
            if (sep < 0) {
                break;
            }
            // a separator at the start denotes the whole tree referral, which is the last candidate
            end = sep == 0 ? 1 : sep;
        }
        log.debug("No tree referral found for path [{}]", path);
        return null;
    }

    /**
     * @return whether this tree may be a DFS share
     * @throws SmbException
     */
    public boolean isPossiblyDfs() throws SmbException {
        if (this.connectionState.get() == 2) {
            // we are connected, so we know
            return isDfs();
        }
        try (SmbTransportImpl transport = this.session.getTransport()) {
            return transport.getNegotiateResponse().isDFSSupported();
        }
    }

    /**
     * @return the session this tree is connected in
     */
    public SmbSessionImpl getSession() {
        return this.session.acquire();
    }

    /**
     * @return the tid
     */
    public int getTid() {
        return this.tid;
    }

    /**
     * @return the tree_num (monotonically increasing counter to track reconnects)
     */
    public long getTreeNum() {
        return this.treeNum;
    }

    /**
     * {@inheritDoc}
     *
     * @see java.lang.Object#hashCode()
     */
    @Override
    public int hashCode() {
        return this.share.hashCode() + 7 * this.service.hashCode();
    }

    @Override
    public <T extends CommonServerMessageBlockResponse> T send(final org.codelibs.jcifs.smb.internal.Request<T> request,
            final RequestParam... params) throws CIFSException {
        return send((CommonServerMessageBlockRequest) request, request.getResponse(),
                params != null && params.length > 0 ? EnumSet.copyOf(Arrays.asList(params)) : EnumSet.noneOf(RequestParam.class));
    }

    <T extends CommonServerMessageBlockResponse> T send(final CommonServerMessageBlockRequest request, final T response)
            throws CIFSException {
        return send(request, response, Collections.<RequestParam> emptySet());
    }

    <T extends CommonServerMessageBlockResponse> T send(final CommonServerMessageBlockRequest request, final T response,
            final Set<RequestParam> params) throws CIFSException {
        try (SmbSessionImpl sess = getSession(); SmbTransportImpl transport = sess.getTransport()) {
            if (response != null) {
                response.clearReceived();
            }

            // try TreeConnectAndX with the request
            // this does not make any sense if we are disconnecting right now
            T chainedResponse = null;
            if (!(request instanceof SmbComTreeDisconnect) && !(request instanceof Smb2TreeDisconnectRequest)) {
                chainedResponse = treeConnect(request, response);
            }
            if (request == null || chainedResponse != null && chainedResponse.isReceived()) {
                return chainedResponse;
            }

            // fall trough if the tree connection is already established
            // and send it as a separate request instead
            String svc = null;
            final int t = this.tid;
            request.setTid(t);

            if (this.encryptData && request instanceof final ServerMessageBlock2 smb2Request) {
                smb2Request.setEncrypt(true);
            }

            if (!transport.isSMB2()) {
                final ServerMessageBlock req = (ServerMessageBlock) request;
                svc = this.service;
                if (svc == null) {
                    // there still is some kind of race condition, where?
                    // this used to trigger "invalid operation..."
                    throw new SmbException("Service is null in state " + this.connectionState.get());
                }
                checkRequest(transport, req, svc);

            }

            if (this.isDfs() && !"IPC".equals(svc) && !"IPC$".equals(this.share) && request instanceof final RequestWithPath preq) {
                /*
                 * When DFS is in action all request paths are
                 * full UNC paths minus the first backslash like
                 * \server\share\path\to\file
                 * as opposed to normally
                 * \path\to\file
                 */
                if (preq.getPath() != null && preq.getPath().length() > 0) {
                    if (log.isDebugEnabled()) {
                        log.debug(String.format("Setting DFS request path from %s to %s", preq.getPath(), preq.getFullUNCPath()));
                    }
                    preq.setResolveInDfs(true);
                    preq.setPath(preq.getFullUNCPath());
                }
            }

            try {
                return sess.send(request, response, params);
            } catch (final SmbException se) {
                if (se.getNtStatus() == NtStatus.NT_STATUS_NETWORK_NAME_DELETED) {
                    /*
                     * Someone removed the share while we were
                     * connected. Bastards! Disconnect this tree
                     * so that it reconnects cleanly should the share
                     * reappear in this client's lifetime.
                     */
                    log.debug("Disconnect tree on NT_STATUS_NETWORK_NAME_DELETED");
                    treeDisconnect(true, true);
                }
                throw se;
            }
        }
    }

    /**
     * @param transport
     * @param request
     * @throws SmbException
     */
    private static void checkRequest(final SmbTransportImpl transport, final ServerMessageBlock request, final String svc)
            throws SmbException {
        if (!"A:".equals(svc)) {
            switch (request.getCommand()) {
            case ServerMessageBlock.SMB_COM_OPEN_ANDX:
            case ServerMessageBlock.SMB_COM_NT_CREATE_ANDX:
            case ServerMessageBlock.SMB_COM_READ_ANDX:
            case ServerMessageBlock.SMB_COM_WRITE_ANDX:
            case ServerMessageBlock.SMB_COM_CLOSE:
            case ServerMessageBlock.SMB_COM_TREE_DISCONNECT:
                break;
            case ServerMessageBlock.SMB_COM_TRANSACTION:
            case ServerMessageBlock.SMB_COM_TRANSACTION2:
                switch (((SmbComTransaction) request).getSubCommand() & 0xFF) {
                case SmbComTransaction.NET_SHARE_ENUM:
                case SmbComTransaction.NET_SERVER_ENUM2:
                case SmbComTransaction.NET_SERVER_ENUM3:
                case SmbComTransaction.TRANS_PEEK_NAMED_PIPE:
                case SmbComTransaction.TRANS_WAIT_NAMED_PIPE:
                case SmbComTransaction.TRANS_CALL_NAMED_PIPE:
                case SmbComTransaction.TRANS_TRANSACT_NAMED_PIPE:
                case SmbComTransaction.TRANS2_GET_DFS_REFERRAL:
                    break;
                default:
                    throw new SmbException("Invalid operation for " + svc + " service: " + request);
                }
                break;
            default:
                throw new SmbException("Invalid operation for " + svc + " service" + request);
            }
        }
    }

    @SuppressWarnings("unchecked")
    <T extends CommonServerMessageBlockResponse> T treeConnect(final CommonServerMessageBlockRequest andx, final T andxResponse)
            throws CIFSException {
        CommonServerMessageBlockRequest request = null;
        TreeConnectResponse response = null;
        try (SmbSessionImpl sess = getSession(); SmbTransportImpl transport = sess.getTransport()) {
            synchronized (transport) {

                // this needs to be done before the reference to the remote hostname later
                transport.ensureConnected();

                if (waitForState(transport) == 2) {
                    // already connected
                    return null;
                }
                final int before = this.connectionState.getAndSet(1);
                if (before == 1) {
                    // concurrent connection attempt
                    if (waitForState(transport) == 2) {
                        // finished connecting
                        return null;
                    }
                    // failure to connect
                    throw new SmbException("Tree disconnected while waiting for connection");
                }
                if (before == 2) {
                    // concurrently connected
                    return null;
                }

                if (log.isDebugEnabled()) {
                    log.debug("Connection state was " + before);
                }

                try {
                    /*
                     * The hostname to use in the path is only known for
                     * sure if the NetBIOS session has been successfully
                     * established.
                     */

                    final String tconHostName = sess.getTargetHost();

                    if (tconHostName == null) {
                        throw new SmbException("Transport disconnected while waiting for connection");
                    }

                    final SmbNegotiationResponse nego = transport.getNegotiateResponse();

                    final String unc = "\\\\" + tconHostName + '\\' + this.share;

                    /*
                     * IBM iSeries doesn't like specifying a service. Always reset
                     * the service to whatever was determined in the constructor.
                     */
                    final String svc = this.service0;

                    /*
                     * Tree Connect And X Request / Response
                     */

                    if (log.isDebugEnabled()) {
                        log.debug("treeConnect: unc=" + unc + ",service=" + svc);
                    }

                    if (transport.isSMB2()) {
                        final Smb2TreeConnectRequest req = new Smb2TreeConnectRequest(sess.getConfig(), unc);
                        // Whether the share requires encryption is only learned from this response, and the
                        // TREE_CONNECT itself goes out in the clear. Compounding onto it would put the caller's
                        // request on the wire unencrypted, so when encryption is available for this session the
                        // request is sent separately once the share's requirement is known.
                        if (andx != null && (!sess.isEncryptionEnabled() || sess.isEncryptData())) {
                            req.chain((ServerMessageBlock2) andx);
                        }
                        request = req;
                    } else {
                        response = new SmbComTreeConnectAndXResponse(sess.getConfig(), (ServerMessageBlock) andxResponse);
                        request = new SmbComTreeConnectAndX(sess.getContext(), ((SmbComNegotiateResponse) nego).getServerData(), unc, svc,
                                (ServerMessageBlock) andx);
                    }

                    response = sess.send(request, response);
                    treeConnected(transport, sess, response);

                    if (andxResponse != null && andxResponse.isReceived()) {
                        return andxResponse;
                    }
                    if (transport.isSMB2()) {
                        return (T) response.getNextResponse();
                    }
                    return null;
                } catch (final IOException se) {
                    // A refused negotiation is not to be tried again by setting up the tree a second time
                    if (!(se instanceof SMBProtocolDowngradeException) && request != null && request.getResponse() != null) {
                        // tree connect might still have succeeded
                        response = (TreeConnectResponse) request.getResponse();
                        if (response.isReceived() && !response.isError() && response.getErrorCode() == NtStatus.NT_STATUS_SUCCESS) {
                            if (transport.isDisconnected()) {
                                throw se;
                            }
                            boolean established = false;
                            try {
                                treeConnected(transport, sess, response);
                                established = true;
                            } catch (final SMBProtocolDowngradeException e2) {
                                // This, not the failure of the request chained to the tree connect, is what the
                                // caller needs to hear
                                this.connectionState.set(0);
                                e2.addSuppressed(se);
                                throw e2;
                            } catch (final IOException e2) {
                                // treeConnected rejects this response as well, so the tree never reached the
                                // connected state. Fall through to the failure path below instead of letting the
                                // exception escape: skipping the reset would leave connectionState at "connecting",
                                // and every later treeConnect would then wait on the transport monitor forever.
                                if (e2 != se) {
                                    se.addSuppressed(e2);
                                }
                            }
                            if (established) {
                                throw se;
                            }
                        }
                    }
                    try {
                        log.debug("Disconnect tree on treeConnectFailure", se);
                        treeDisconnect(true, true);
                    } finally {
                        this.connectionState.set(0);
                    }
                    throw se;
                } catch (final RuntimeException e) {
                    this.connectionState.set(0);
                    throw e;
                } finally {
                    transport.notifyAll();
                }
            }
        }
    }

    /**
     * @param transport
     * @param sess
     * @param response
     * @throws IOException
     */
    private void treeConnected(final SmbTransportImpl transport, final SmbSessionImpl sess, final TreeConnectResponse response)
            throws CIFSException {
        if (!response.isValidTid()) {
            throw new SmbException("TreeID is invalid");
        }
        this.tid = response.getTid();
        final String rsvc = response.getService();
        if (rsvc == null && !transport.isSMB2()) {
            throw new SmbException("Service is NULL");
        }

        if (transport.getContext().getConfig().isIpcSigningEnforced() && ("IPC$".equals(this.getShare()) || "IPC".equals(rsvc))
                && !sess.getCredentials().isAnonymous() && sess.getDigest() == null) {
            throw new SmbException("IPC signing is enforced, but no signing is available");
        }

        this.service = rsvc;
        this.inDfs = response.isShareDfs();

        if (response instanceof final Smb2TreeConnectResponse tcr) {
            // A share can demand encryption even when the session does not (MS-SMB2 2.2.10); this is the only
            // place that requirement is announced.
            this.encryptData = (tcr.getShareFlags() & Smb2TreeConnectResponse.SMB2_SHAREFLAG_ENCRYPT_DATA) != 0;
            if (this.encryptData) {
                if (!sess.isEncryptionEnabled()) {
                    throw new SmbUnsupportedOperationException(
                            "Share '" + this.share + "' requires encryption but no encryption context is available");
                }
                if (log.isDebugEnabled()) {
                    log.debug("Share " + this.share + " requires encryption");
                }
            }
        }
        this.treeNum = TREE_CONN_COUNTER.incrementAndGet();

        this.connectionState.set(2); // connected

        try {
            validateNegotiation(transport, sess);
        } catch (final CIFSException se) {
            try {
                transport.disconnect(true);
            } catch (final IOException e) {
                log.warn("Failed to disconnect transport", e);
                se.addSuppressed(e);
            }
            throw se;
        }
    }

    /**
     * Has the server repeat what was negotiated, in a signed or encrypted exchange (MS-SMB2 3.2.5.5). The server in
     * turn compares what the client says it sent, and drops the connection if it saw something else. SMB 3.1.1 has
     * preauthentication integrity instead.
     *
     * @param trans
     * @param sess
     * @throws CIFSException if the answer differs from the NEGOTIATE response, or there is no answer to trust
     */
    private void validateNegotiation(final SmbTransportImpl trans, final SmbSessionImpl sess) throws CIFSException {
        if (!trans.isSMB2() || !sess.getConfig().isRequireSecureNegotiate() || !sess.getConfig().isValidateNegotiate()) {
            log.debug("Secure negotiation does not apply");
            return;
        }

        final Smb2NegotiateResponse nego = (Smb2NegotiateResponse) trans.getNegotiateResponse();
        final DialectVersion dialect = nego.getSelectedDialect();
        if (!dialect.atLeast(DialectVersion.SMB300) || dialect.atLeast(DialectVersion.SMB311)) {
            log.debug("Secure negotiation does not apply to " + dialect);
            return;
        }
        // Guest and anonymous sessions have no key to protect the exchange with
        if (sess.getDigest() == null) {
            log.debug("Secure negotiation does not apply to an unsigned session");
            return;
        }

        // The server compares these with what it received, so they come from the request that was sent
        final Smb2NegotiateRequest offered = trans.getNegotiateRequest();

        log.debug("Sending VALIDATE_NEGOTIATE_INFO");
        final Smb2IoctlRequest req = new Smb2IoctlRequest(sess.getConfig(), Smb2IoctlRequest.FSCTL_VALIDATE_NEGOTIATE_INFO);
        req.setFlags(Smb2IoctlRequest.SMB2_O_IOCTL_IS_FSCTL);
        req.setMaxOutputResponse(VALIDATE_NEGOTIATE_RESPONSE_SIZE);
        req.setInputData(new ValidateNegotiateInfoRequest(offered.getCapabilities(), offered.getClientGuid(), offered.getSecurityMode(),
                offered.getDialects()));

        final Smb2IoctlResponse resp;
        try {
            resp = send(req, RequestParam.NO_RETRY);
        } catch (final SMBSignatureValidationException e) {
            throw new SMBProtocolDowngradeException("Signature error during negotiate validation", e);
        } catch (final SmbException e) {
            checkValidationError(req.getResponse(), e);
            return;
        }
        final ValidateNegotiateInfoResponse out = resp.getOutputData(ValidateNegotiateInfoResponse.class);

        if (resp.getOutputLength() < VALIDATE_NEGOTIATE_RESPONSE_SIZE || nego.getSecurityMode() != out.getSecurityMode()
                || nego.getCapabilities() != out.getCapabilities() || nego.getDialectRevision() != out.getDialect()
                || !Arrays.equals(nego.getServerGuid(), out.getServerGuid())) {
            throw new SMBProtocolDowngradeException("Negotiate validation does not match the NEGOTIATE response of the server");
        }

        log.debug("Secure negotiation OK");
    }

    /**
     * Decides what a failed negotiate validation means. A server that does not implement it says so with a signed
     * error, for which there is no single status; the connection is as good as it was.
     *
     * @param reply the reply to the validation, if any
     * @param failure how sending it failed
     * @throws CIFSException if the connection must not be used
     */
    private static void checkValidationError(final Smb2IoctlResponse reply, final SmbException failure) throws CIFSException {
        if (reply == null || !reply.isReceived() || reply.getException() != null) {
            throw failure;
        }
        switch (reply.getErrorCode()) {
        case NtStatus.NT_STATUS_ACCESS_DENIED:
            throw new SMBProtocolDowngradeException("The server rejected the negotiate validation", failure);
        // These say nothing about the server's support, and the first one is accepted unsigned
        case NT_STATUS_USER_SESSION_DELETED:
        case NT_STATUS_NETWORK_SESSION_EXPIRED:
        case NtStatus.NT_STATUS_NETWORK_NAME_DELETED:
        case NtStatus.NT_STATUS_SUCCESS:
            throw failure;
        default:
            log.debug("The server does not validate the negotiation", failure);
        }
    }

    /**
     * @param transport
     * @return
     * @throws SmbException
     */
    private int waitForState(final SmbTransportImpl transport) throws SmbException {
        int cs;
        while ((cs = this.connectionState.get()) != 0) {
            if (cs == 2) {
                return cs;
            }
            if (cs == 3) {
                throw new SmbException("Disconnecting during tree connect");
            }
            try {
                log.debug("Waiting for transport");
                transport.wait();
            } catch (final InterruptedException ie) {
                throw new SmbException(ie.getMessage(), ie);
            }
        }
        return cs;
    }

    /**
     *
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.impl.SmbTreeInternal#connectLogon(org.codelibs.jcifs.smb.CIFSContext)
     */
    @Override
    @Deprecated
    public void connectLogon(final CIFSContext tf) throws SmbException {
        if (tf.getConfig().getLogonShare() == null) {
            try {
                treeConnect(null, null);
            } catch (final SmbException e) {
                throw e;
            } catch (final CIFSException e) {
                throw SmbException.wrap(e);
            }
        } else {
            final Trans2FindFirst2 req = new Trans2FindFirst2(tf.getConfig(), "\\", "*", SmbConstants.ATTR_DIRECTORY,
                    tf.getConfig().getListCount(), tf.getConfig().getListSize());
            final Trans2FindFirst2Response resp = new Trans2FindFirst2Response(tf.getConfig());
            try {
                send(req, resp);
            } catch (final SmbException e) {
                throw e;
            } catch (final CIFSException e) {
                throw new SmbException("Logon share connection failed", e);
            }
        }
    }

    boolean treeDisconnect(final boolean inError, final boolean inUse) {
        boolean wasInUse = false;
        try (SmbSessionImpl sess = getSession(); SmbTransportImpl transport = sess.getTransport()) {
            synchronized (transport) {
                final int st = this.connectionState.getAndSet(3);
                if (st == 2) {
                    final long l = this.usageCount.get();
                    if ((inUse ? l != 1 : l > 0)) {
                        log.warn("Disconnected tree while still in use " + this);
                        dumpResource();
                        wasInUse = true;
                        if (sess.getConfig().isTraceResourceUsage()) {
                            throw new RuntimeCIFSException("Disconnected tree while still in use");
                        }
                    }

                    if (!inError && this.tid != -1) {
                        try {
                            if (transport.isSMB2()) {
                                final Smb2TreeDisconnectRequest req = new Smb2TreeDisconnectRequest(sess.getConfig());
                                send(req.ignoreDisconnect());
                            } else {
                                send(new SmbComTreeDisconnect(sess.getConfig()), new SmbComBlankResponse(sess.getConfig()));
                            }
                        } catch (final CIFSException se) {
                            log.error("Tree disconnect failed", se);
                        }
                    }
                }
                this.inDfs = false;
                this.inDomainDfs = false;
                this.connectionState.set(0);
                transport.notifyAll();
            }
        }
        return wasInUse;
    }

    /**
     *
     */
    private void dumpResource() {
        if (!this.traceResource) {
            return;
        }

        synchronized (this.acquires) {
            for (final StackTraceElement[] acq : this.acquires) {
                log.debug("Acquire " + Arrays.toString(acq));
            }
        }

        synchronized (this.releases) {
            for (final StackTraceElement[] rel : this.releases) {
                log.debug("Release " + Arrays.toString(rel));
            }
        }
    }

    @Override
    public String toString() {
        return "SmbTree[share=" + this.share + ",service=" + this.service + ",tid=" + this.tid + ",inDfs=" + this.inDfs + ",inDomainDfs="
                + this.inDomainDfs + ",connectionState=" + this.connectionState + ",usage=" + this.usageCount.get() + "]";
    }

}
