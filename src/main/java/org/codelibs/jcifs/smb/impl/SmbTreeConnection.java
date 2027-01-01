/*
 * © 2017 AgNO3 Gmbh & Co. KG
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
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.DfsReferralData;
import org.codelibs.jcifs.smb.RuntimeCIFSException;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.SmbResourceLocator;
import org.codelibs.jcifs.smb.SmbTreeHandle;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockResponse;
import org.codelibs.jcifs.smb.internal.RequestWithPath;
import org.codelibs.jcifs.smb.internal.dfs.DfsReferralDataInternal;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComClose;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComFindClose2;
import org.codelibs.jcifs.smb.internal.smb1.trans.nt.NtTransQuerySecurityDesc;
import org.codelibs.jcifs.smb.util.SmbUpcase;
import org.codelibs.jcifs.smb.util.transport.RequestTimeoutException;
import org.codelibs.jcifs.smb.util.transport.TransportException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * This class encapsulates the logic for switching tree connections
 *
 * Switching trees can occur either when the tree has been disconnected by failure or idle-timeout - as well as on
 * DFS referrals.
 *
 * @author mbechler
 *
 */
class SmbTreeConnection {

    private static final Logger log = LoggerFactory.getLogger(SmbTreeConnection.class);

    private final CIFSContext ctx;
    private final SmbTreeConnection delegate;
    private SmbTreeImpl tree;
    private volatile boolean treeAcquired;
    private volatile boolean delegateAcquired;

    private SmbTransportInternal exclusiveTransport;
    private boolean nonPooled;

    private final AtomicLong usageCount = new AtomicLong();

    private static final Random RAND = new Random();

    // set once this connection has a tree of its own choosing: the delegate's may be of another share
    private boolean switched;

    protected SmbTreeConnection(final CIFSContext ctx) {
        this.ctx = ctx;
        this.delegate = null;
    }

    protected SmbTreeConnection(final SmbTreeConnection treeConnection) {
        this.ctx = treeConnection.ctx;
        this.delegate = treeConnection;
    }

    static SmbTreeConnection create(final CIFSContext c) {
        if (c.getConfig().isTraceResourceUsage()) {
            return new SmbTreeConnectionTrace(c);
        }
        return new SmbTreeConnection(c);
    }

    static SmbTreeConnection create(final SmbTreeConnection c) {
        if (c.ctx.getConfig().isTraceResourceUsage()) {
            return new SmbTreeConnectionTrace(c);
        }
        return new SmbTreeConnection(c);
    }

    /**
     * @return the active configuration
     */
    public Configuration getConfig() {
        return this.ctx.getConfig();
    }

    private synchronized SmbTreeImpl getTree() {
        final SmbTreeImpl t = this.tree;
        if (t != null) {
            return t.acquire(false);
        }
        if (this.delegate != null && !this.switched) {
            this.tree = this.delegate.getTree();
            return this.tree;
        }
        return t;
    }

    /**
     * @return
     */
    private synchronized SmbTreeImpl getTreeInternal() {
        final SmbTreeImpl t = this.tree;
        if (t != null) {
            return t;
        }
        if (this.delegate != null && !this.switched) {
            return this.delegate.getTreeInternal();
        }
        return null;
    }

    /**
     * @param t
     */
    private synchronized void switchTree(final SmbTreeImpl t) {
        try (SmbTreeImpl old = getTree()) {
            if (old == t) {
                return;
            }
            final boolean wasAcquired = this.treeAcquired;
            log.debug("Switching tree");
            if (t != null) {
                log.debug("Acquired tree on switch " + t);
                t.acquire();
                this.treeAcquired = true;
            } else {
                this.treeAcquired = false;
            }

            this.tree = t;
            this.switched = true;
            if ((old != null) && wasAcquired) {
                // release
                old.release(true);
            }
            if (this.delegate != null && this.delegateAcquired) {
                log.debug("Releasing delegate");
                this.delegateAcquired = false;
                this.delegate.release();
            }
        }
    }

    /**
     * @return tree connection with increased usage count
     */
    public SmbTreeConnection acquire() {
        final long usage = this.usageCount.incrementAndGet();
        if (log.isTraceEnabled()) {
            log.trace("Acquire tree connection " + usage + " " + this);
        }

        if (usage == 1) {
            synchronized (this) {
                try (SmbTreeImpl t = getTree()) {
                    if ((t != null) && !this.treeAcquired) {
                        if (log.isDebugEnabled()) {
                            log.debug("Acquire tree on first usage " + t);
                        }
                        t.acquire();
                        this.treeAcquired = true;
                    }
                }
                if (this.delegate != null && !this.delegateAcquired) {
                    log.debug("Acquire delegate on first usage");
                    this.delegate.acquire();
                    this.delegateAcquired = true;
                }
            }
        }

        return this;

    }

    /**
     *
     */
    public void release() {
        final long usage = this.usageCount.decrementAndGet();
        if (log.isTraceEnabled()) {
            log.trace("Release tree connection " + usage + " " + this);
        }

        if (usage == 0) {
            synchronized (this) {
                try (SmbTreeImpl t = getTree()) {
                    if (this.treeAcquired && t != null) {
                        if (log.isDebugEnabled()) {
                            log.debug("Tree connection no longer in use, release tree " + t);
                        }
                        this.treeAcquired = false;
                        t.release();
                    }
                }
                if (this.delegate != null && this.delegateAcquired) {
                    this.delegateAcquired = false;
                    this.delegate.release();
                }
            }

            final SmbTransportInternal et = this.exclusiveTransport;
            if (et != null) {
                synchronized (this) {
                    try {
                        log.debug("Disconnecting exclusive transport");
                        this.exclusiveTransport = null;
                        this.tree = null;
                        this.treeAcquired = false;
                        et.close();
                        et.disconnect(false, false);
                    } catch (final Exception e) {
                        log.error("Failed to close exclusive transport", e);
                    }
                }
            }
        } else if (usage < 0) {
            log.error("Usage count dropped below zero " + this);
            throw new RuntimeCIFSException("Usage count dropped below zero");
        }
    }

    protected void checkRelease() {
        if (isConnected() && this.usageCount.get() != 0) {
            log.warn("Tree connection was not properly released " + this);
        }
    }

    synchronized void disconnect(final boolean inError) {
        try (SmbSessionImpl session = getSession()) {
            if (session == null) {
                return;
            }
            try (SmbTransportImpl transport = session.getTransport()) {
                synchronized (transport) {
                    final SmbTreeImpl t = getTreeInternal();
                    if (t != null) {
                        try {
                            t.treeDisconnect(inError, true);
                        } finally {
                            this.tree = null;
                            this.treeAcquired = false;
                        }
                    } else {
                        this.delegate.disconnect(inError);
                    }
                }
            }
        }
    }

    <T extends CommonServerMessageBlockResponse> T send(final SmbResourceLocatorImpl loc, final CommonServerMessageBlockRequest request,
            final T response, final RequestParam... params) throws CIFSException {
        return send(loc, request, response,
                params.length == 0 ? EnumSet.noneOf(RequestParam.class) : EnumSet.copyOf(Arrays.asList(params)));
    }

    <T extends CommonServerMessageBlockResponse> T send(final SmbResourceLocatorImpl loc, final CommonServerMessageBlockRequest request,
            final T response, final Set<RequestParam> params) throws CIFSException {
        CIFSException last = null;
        final RequestWithPath rpath = request instanceof RequestWithPath r ? r : null;
        String savedPath = rpath != null ? rpath.getPath() : null;
        final String savedFullPath = rpath != null ? rpath.getFullUNCPath() : null;

        String fullPath = "\\" + loc.getServerWithDfs() + "\\" + loc.getShare() + loc.getUNCPath();
        final int maxRetries = this.ctx.getConfig().getMaxRequestRetries();
        for (int retries = 1; retries <= maxRetries; retries++) {

            if (rpath != null) {
                rpath.setFullUNCPath(null, null, fullPath);
            }

            try {
                return send0(loc, request, response, params);
            } catch (final SmbException smbe) {
                // Retrying only makes sense if the invalid parameter is an tree id. If we have a stale file descriptor
                // retrying make no sense, as it will never become available again.
                // An interrupted wait for a reply arrives as a transport error too, but the caller has asked to stop: a
                // retry would only wait again, and the disconnect before it would drop a connection others share.
                if (params.contains(RequestParam.NO_RETRY) || causedByInterrupt(smbe)
                        || !(smbe.getCause() instanceof TransportException) && smbe.getNtStatus() != NtStatus.NT_STATUS_INVALID_PARAMETER) {
                    log.debug("Not retrying", smbe);
                    throw smbe;
                }
                log.debug("send", smbe);
                last = smbe;
            } catch (final CIFSException e) {
                log.debug("send", e);
                last = e;
            }
            // If we get here, we got the 'The Parameter is incorrect' error or a transport exception
            // Disconnect and try again from scratch.

            if (log.isDebugEnabled()) {
                log.debug(String.format("Retrying (%d/%d) request %s", retries, maxRetries, request));
            }

            // should we disconnect the transport here? otherwise we make an additional attempt to detect that if the
            // server closed the connection as a result
            log.debug("Disconnecting tree on send retry", last);
            disconnect(true);

            if (retries >= maxRetries) {
                break;
            }

            try {
                if (retries != 1) {
                    // backoff, but don't delay the first attempt as there are various reasons that can be fixed
                    // immediately
                    Thread.sleep(500 + RAND.nextInt(1000));
                }
            } catch (final InterruptedException e) {
                log.debug("interrupted sleep in send", e);
            }

            if (request != null) {
                log.debug("Restting request");
                request.reset();
            }
            if (rpath != null) {
                // resolveDfs() and tree.send() modify the request packet.
                // I want to restore it before retrying. request.reset()
                // restores almost everything that was modified, except the path.
                final String currentPath = "\\" + loc.getServerWithDfs() + "\\" + loc.getShare() + loc.getUNCPath();
                if (!currentPath.equals(fullPath)) {
                    // a referral has moved the location: the path from before it names another file on that share
                    fullPath = currentPath;
                    savedPath = rpath.getPath();
                }
                rpath.setPath(savedPath);
                rpath.setFullUNCPath(rpath.getDomain(), rpath.getServer(), savedFullPath);
            }
            if (response != null) {
                response.reset();
            }

            try (SmbTreeHandle th = connectWrapException(loc)) {
                log.debug("Have new tree connection for retry");
            } catch (final SmbException e) {
                log.debug("Failed to connect tree on retry", e);
                last = e;
            }
        }

        if (last != null) {
            log.debug("All attempts have failed, last exception", last);
            throw last;
        }
        throw new SmbException("All attempts failed, but no exception");
    }

    /**
     * Whether a failure was caused by the calling thread being interrupted.
     *
     * Only {@link InterruptedException} counts: {@link java.io.InterruptedIOException} would also match a
     * {@link java.net.SocketTimeoutException}, which is a transport failure worth retrying.
     */
    private static boolean causedByInterrupt(final Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof InterruptedException) {
                return true;
            }
        }
        return false;
    }

    private <T extends CommonServerMessageBlockResponse> T send0(final SmbResourceLocatorImpl loc,
            final CommonServerMessageBlockRequest request, final T response, final Set<RequestParam> params)
            throws CIFSException, DfsReferral {
        boolean retargeted = false;
        for (int limit = 10; limit > 0; limit--) {
            if (request instanceof RequestWithPath && !retargeted) {
                ensureDFSResolved(loc, (RequestWithPath) request);
            }
            try (SmbTreeImpl t = getTree()) {
                if (t == null) {
                    throw new CIFSException("Failed to get tree connection");
                }
                return t.send(request, response, params);
            } catch (final DfsReferral dre) {
                if (dre.getData().unwrap(DfsReferralDataInternal.class).isResolveHashes()) {
                    throw dre;
                }
                request.reset();
                log.trace("send0", dre);
            } catch (final SmbSymlinkException se) {
                // A symbolic link is the same shape of answer as a referral: the server declines the
                // path and says where to look instead. So it is retried here, against the same bound
                // - which counts redirections rather than stack depth, and so cannot be tripped by
                // how deeply nested the caller happens to be.
                if (!this.ctx.getConfig().isFollowSymlinks() || !(request instanceof final RequestWithPath rpath)) {
                    throw se;
                }
                final String target = resolveSymlink(se.getPath(), se.getSubstituteName(), se.isRelative(), se.getUnparsedPathLength());
                if (target == null) {
                    // An absolute target, or one that would climb out of the share. Report the link
                    // exactly as it would be reported with following turned off.
                    throw se;
                }
                if (log.isDebugEnabled()) {
                    log.debug("Following symlink " + se.getPath() + " to " + target);
                }
                request.reset();
                retarget(rpath, target);
                retargeted = true;
            }
        }

        throw new CIFSException("Loop in DFS referrals or symbolic links");
    }

    /**
     * Works out the path a symbolic link points at.
     *
     * <p>
     * UnparsedPathLength counts the UTF-16 bytes of the requested path the server did not consume
     * before it hit the link, the separator ahead of them included, so everything before that tail
     * ends with the link itself and is what the target replaces. Measured against Samba 4.22 and
     * Windows Server 2025, which agree.
     * </p>
     *
     * @param requested the full UNC path that was asked for
     * @param substituteName the target the server named
     * @param relative whether that target is relative to the directory holding the link
     * @param unparsedPathLength how much of the requested path was left unconsumed, in bytes
     * @return the full UNC path to retry, or null when the link cannot be followed
     */
    static String resolveSymlink(final String requested, final String substituteName, final boolean relative,
            final int unparsedPathLength) {
        if (requested == null || substituteName == null || substituteName.isEmpty()) {
            return null;
        }
        if (!relative) {
            // Absolute targets are in the server's own namespace - \??\C:\... on Windows, a POSIX
            // path on Samba - and name something this share cannot address.
            return null;
        }
        if (unparsedPathLength < 0 || unparsedPathLength % 2 != 0) {
            return null;
        }
        final int tail = unparsedPathLength / 2;
        if (tail > requested.length()) {
            return null;
        }
        String consumed = requested.substring(0, requested.length() - tail);
        String remainder = requested.substring(requested.length() - tail);
        // A directory is addressed with a trailing separator, and the server still reports nothing
        // unconsumed. That separator belongs to the tail rather than to the link's own name: taken
        // literally it makes the link its own parent, and the target is then appended to the link
        // instead of replacing it.
        while (consumed.length() > 1 && consumed.charAt(consumed.length() - 1) == '\\') {
            consumed = consumed.substring(0, consumed.length() - 1);
            remainder = "\\" + remainder;
        }
        final int lastSeparator = consumed.lastIndexOf('\\');
        if (lastSeparator < 0) {
            return null;
        }

        final String[] parent = consumed.substring(0, lastSeparator).split("\\\\");
        // Each appended segment needs at least one character of the target, so this cannot overflow.
        final String[] segments = new String[parent.length + substituteName.length()];
        int depth = 0;
        for (final String segment : parent) {
            if (!segment.isEmpty()) {
                segments[depth] = segment;
                depth++;
            }
        }
        // \server\share is the floor. A target that would climb past it leaves the share, and the
        // client has no way to address what is on the other side.
        final int floor = 2;
        if (depth < floor) {
            return null;
        }
        for (final String segment : substituteName.replace('/', '\\').split("\\\\")) {
            if (segment.isEmpty() || ".".equals(segment)) {
                continue;
            }
            if ("..".equals(segment)) {
                if (depth <= floor) {
                    return null;
                }
                depth--;
                continue;
            }
            segments[depth] = segment;
            depth++;
        }

        final StringBuilder sb = new StringBuilder();
        for (int i = 0; i < depth; i++) {
            sb.append('\\').append(segments[i]);
        }
        return sb.append(remainder).toString();
    }

    /**
     * Points a request at another path, in both of the forms a request carries: a request is sent
     * with a share-relative path normally and with the full UNC path when DFS is in play, and which
     * one applies is decided further down.
     *
     * @param request the request to retarget
     * @param fullUncPath the full UNC path to aim it at
     */
    private static void retarget(final RequestWithPath request, final String fullUncPath) {
        request.setFullUNCPath(request.getDomain(), request.getServer(), fullUncPath);
        request.setPath(belowShare(fullUncPath));
    }

    /**
     * Strips the server and share from a full UNC path, leaving the part a request carries when DFS
     * is not in play.
     *
     * @param fullUncPath a path of the form {@code \server\share\path}
     * @return the path below the share, or {@code \} for the share itself
     */
    private static String belowShare(final String fullUncPath) {
        int separators = 0;
        for (int i = 0; i < fullUncPath.length(); i++) {
            if (fullUncPath.charAt(i) == '\\') {
                separators++;
                if (separators == 3) {
                    return fullUncPath.substring(i);
                }
            }
        }
        return "\\";
    }

    /**
     * @param loc
     * @return tree handle
     * @throws SmbException
     */
    public SmbTreeHandleImpl connectWrapException(final SmbResourceLocatorImpl loc) throws SmbException {
        try {
            return connect(loc);
        } catch (final SmbException se) {
            throw se;
        } catch (final IOException ioe) {
            throw new SmbException("Failed to connect to server", ioe);
        }
    }

    /**
     * @param loc
     * @return tree handle
     * @throws IOException
     */
    public synchronized SmbTreeHandleImpl connect(final SmbResourceLocatorImpl loc) throws IOException {
        try (SmbSessionImpl session = getSession()) {
            if (isConnected()) {
                try (SmbTransportImpl transport = session.getTransport()) {
                    if (transport.isDisconnected() || transport.getRemoteHostName() == null) {
                        /*
                         * Tree/session thinks it is connected but transport disconnected
                         * under it, reset tree to reflect the truth.
                         */
                        log.debug("Disconnecting failed tree and session");
                        disconnect(true);
                    }
                }
            }

            if (isConnected() && !isElsewhere(loc)) {
                log.trace("Already connected");
                return new SmbTreeHandleImpl(loc, this);
            }

            return connectHost(loc, loc.getServerWithDfs());
        }

    }

    /**
     * @return whether we have a valid tree connection
     */
    @SuppressWarnings("resource")
    public synchronized boolean isConnected() {
        final SmbTreeImpl t = getTreeInternal();
        return t != null && t.isConnected();
    }

    /**
     *
     * @param loc
     * @param host
     * @return tree handle
     * @throws IOException
     */
    public synchronized SmbTreeHandleImpl connectHost(final SmbResourceLocatorImpl loc, final String host) throws IOException {
        return connectHost(loc, host, null);
    }

    /**
     *
     * @param loc
     * @param host
     * @param referral
     * @return tree handle
     * @throws IOException
     */
    public synchronized SmbTreeHandleImpl connectHost(final SmbResourceLocatorImpl loc, String host, final DfsReferralData referral)
            throws IOException {
        String targetDomain = ctx.getCredentials().getUserDomain();
        try (SmbTreeImpl t = getTree()) {
            if (t != null) {
                if (log.isDebugEnabled()) {
                    log.debug("Tree is " + t);
                }

                if (SmbUpcase.equalNames(loc.getShare(), t.getShare())) {
                    try (SmbSessionImpl session = t.getSession()) {
                        targetDomain = session.getTargetDomain();
                        // a referred tree may be on a further target of the link than the one the location names
                        final String server = referral != null ? referral.getServer() : host;
                        if (!session.isFailed() && (referral == null && loc.getDfsReferral() == null && t.isInDomainDfs()
                                || server != null && server.equalsIgnoreCase(session.getTargetHost()))) {
                            try (SmbTransportImpl trans = session.getTransport();
                                    SmbTreeImpl ct = connectTree(loc, host, t.getShare(), trans, t, null)) {
                                switchTree(ct);
                                return new SmbTreeHandleImpl(loc, this);
                            }
                        }
                        log.debug("Session no longer valid");
                    }
                }
            }
        }

        final String hostName = loc.getServerWithDfs();
        final String path = loc.getType() == SmbConstants.TYPE_SHARE || loc.getUNCPath() == null || "\\".equals(loc.getUNCPath()) ? null
                : loc.getUNCPath();
        String share = loc.getShare();

        final DfsReferralData start = referral != null ? referral : this.ctx.getDfs().resolve(this.ctx, hostName, loc.getShare(), path);
        DfsReferralData dr = start;
        IOException last = null;
        boolean connectedAgain = false;
        boolean again;
        do {
            again = false;
            SmbTransportInternal used = null;
            if (dr != null) {
                targetDomain = dr.getDomain();
                host = dr.getServer().toLowerCase(Locale.ROOT);
                share = dr.getShare();
            }

            try {

                if (this.nonPooled) {
                    if (log.isDebugEnabled()) {
                        log.debug("Using exclusive transport for " + this);
                    }
                    this.exclusiveTransport = this.ctx.getTransportPool()
                            .getSmbTransport(this.ctx, host, loc.getPort(), true, loc.shouldForceSigning())
                            .unwrap(SmbTransportInternal.class);
                    final SmbTransportInternal trans = this.exclusiveTransport;
                    used = trans;
                    try (SmbSessionInternal smbSession = trans.getSmbSession(this.ctx, host, targetDomain).unwrap(SmbSessionInternal.class);
                            SmbTreeImpl uct = smbSession.getSmbTree(share, null).unwrap(SmbTreeImpl.class);
                            SmbTreeImpl ct = connectTree(loc, host, share, trans, uct, dr)) {

                        if (dr != null) {
                            useReferral(loc, ct, dr, start, referral != null, path);
                        }
                        switchTree(ct);
                        return new SmbTreeHandleImpl(loc, this);
                    }
                }

                try (SmbTransportInternal trans = this.ctx.getTransportPool()
                        .getSmbTransport(this.ctx, host, loc.getPort(), false, loc.shouldForceSigning())
                        .unwrap(SmbTransportInternal.class);
                        SmbSessionInternal smbSession = trans.getSmbSession(this.ctx, host, targetDomain).unwrap(SmbSessionInternal.class);
                        SmbTreeImpl uct = smbSession.getSmbTree(share, null).unwrap(SmbTreeImpl.class);
                        SmbTreeImpl ct = connectTree(loc, host, share, used = trans, uct, dr)) {
                    if (dr != null) {
                        useReferral(loc, ct, dr, start, referral != null, path);
                    }
                    switchTree(ct);
                    return new SmbTreeHandleImpl(loc, this);
                }
            } catch (final IOException e) {
                last = e;
                // a connection from the pool can go away just as it is handed out, and nothing else retries this
                again = !connectedAgain && isLost(used, e);
                connectedAgain |= again;
                log.debug(again ? "Connection lost, connecting again" : "Referral failed, trying next", e);
            }

            if (!again && dr != null) {
                dr = dr.next();
            }
        } while (again || dr != start);
        throw last;
    }

    /*
     * Whether the connection went away while the tree was being connected on it, so that another one may serve. A reply
     * that did not come in time is not that: another connection would only be waited on as long again.
     */
    private static boolean isLost(final SmbTransportInternal trans, final IOException failure) {
        if (trans == null || !trans.isDisconnected() || causedByInterrupt(failure) || Thread.currentThread().isInterrupted()) {
            return false;
        }
        boolean transportFailure = false;
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof RequestTimeoutException || cause instanceof SocketTimeoutException) {
                return false;
            }
            transportFailure |= cause instanceof TransportException;
        }
        return transportFailure;
    }

    /*
     * Records on the tree the target of a link that answered. With turnedOver, the location already names a target of
     * that link, which need not be this one.
     */
    private static void useReferral(final SmbResourceLocatorImpl loc, final SmbTreeImpl tree, final DfsReferralData used,
            final DfsReferralData first, final boolean turnedOver, final String path) throws CIFSException {
        tree.setTreeReferral(used, path);
        if (used != first) {
            used.unwrap(DfsReferralDataInternal.class).replaceCache();
        }
        if (turnedOver) {
            loc.handleDFSReferral(used, null);
        } else if (loc.getDfsReferral() != null) {
            // a link on a share that an earlier one led to consumes the path there, not the one of the URL
            loc.rebaseDfsPath();
            loc.handleDFSReferral(used, null);
        }
    }

    /**
     * @param loc
     * @param addr
     * @param trans
     * @param t
     * @throws CIFSException
     */
    private SmbTreeImpl connectTree(final SmbResourceLocatorImpl loc, final String addr, final String share,
            final SmbTransportInternal trans, final SmbTreeImpl t, final DfsReferralData referral) throws CIFSException {
        if (log.isDebugEnabled() && trans.isSigningOptional() && !loc.isIPC() && !this.ctx.getConfig().isSigningEnforced()) {
            log.debug("Signatures for file enabled but not required " + this);
        }

        if (referral != null) {
            t.markDomainDfs();
        }

        try {
            if (log.isTraceEnabled()) {
                log.trace("doConnect: " + addr);
            }
            t.treeConnect(null, null);
            return t.acquire();
        } catch (final SmbAuthException sae) {
            log.debug("Authentication failed", sae);
            return retryAuthentication(loc, share, trans, t, referral, sae);
        }
    }

    private SmbTreeImpl retryAuthentication(final SmbResourceLocatorImpl loc, final String share, final SmbTransportInternal trans,
            final SmbTreeImpl t, final DfsReferralData referral, final SmbAuthException sae) throws SmbAuthException, CIFSException {
        try (SmbSessionImpl treesess = t.getSession()) {
            if (treesess.getCredentials().isAnonymous() || treesess.getCredentials().isGuest()) {
                // refresh anonymous session or fallback to anonymous from guest login
                try (SmbSessionInternal s =
                        trans.getSmbSession(this.ctx.withAnonymousCredentials(), treesess.getTargetHost(), treesess.getTargetDomain())
                                .unwrap(SmbSessionInternal.class);
                        SmbTreeImpl tr = s.getSmbTree(share, null).unwrap(SmbTreeImpl.class)) {
                    tr.treeConnect(null, null);
                    log.debug("Anonymous retry succeeded");
                    return tr.acquire();
                } catch (final Exception e) {
                    log.debug("Retry also failed", e);
                    throw sae;
                }
            } else {
                if (!this.ctx.renewCredentials(loc.getURL().toString(), sae)) {
                    throw sae;
                }
                log.debug("Trying to renew credentials after auth error");
                try (SmbSessionInternal s = trans.getSmbSession(this.ctx, treesess.getTargetHost(), treesess.getTargetDomain())
                        .unwrap(SmbSessionInternal.class); SmbTreeImpl tr = s.getSmbTree(share, null).unwrap(SmbTreeImpl.class)) {
                    if (referral != null) {
                        tr.markDomainDfs();
                    }
                    tr.treeConnect(null, null);
                    return tr.acquire();
                }
            }

        }
    }

    SmbResourceLocator ensureDFSResolved(final SmbResourceLocatorImpl loc) throws CIFSException {
        return ensureDFSResolved(loc, null);
    }

    SmbResourceLocator ensureDFSResolved(final SmbResourceLocatorImpl loc, final RequestWithPath request) throws CIFSException {
        if (request instanceof SmbComClose) {
            return loc;
        }

        for (int retries = 0; retries < 1 + this.ctx.getConfig().getMaxRequestRetries(); retries++) {
            try {
                return resolveDfs0(loc, request, true);
            } catch (final SmbException smbe) {
                // The connection may have been dropped?
                if (smbe.getNtStatus() != NtStatus.NT_STATUS_NOT_FOUND && !(smbe.getCause() instanceof TransportException)) {
                    throw smbe;
                }
                log.debug("resolveDfs", smbe);
            }
            // If we get here, we apparently have a bad connection.
            // Disconnect and try again.
            if (log.isDebugEnabled()) {
                log.debug("Retrying (" + retries + ") resolveDfs: " + request);
            }
            log.debug("Disconnecting tree on DFS retry");
            disconnect(true);
            try {
                Thread.sleep(500 + RAND.nextInt(5000));
            } catch (final InterruptedException e) {
                log.debug("resolveDfs", e);
            }

            try (SmbTreeHandle th = connectWrapException(loc)) {}
        }

        return loc;
    }

    private SmbResourceLocator resolveDfs0(final SmbResourceLocatorImpl loc, final RequestWithPath request, final boolean mayReconnect)
            throws CIFSException {
        try (SmbTreeHandleImpl th = connectWrapException(loc);
                SmbSessionImpl session = th.getSession();
                SmbTransportImpl transport = session.getTransport();
                SmbTreeImpl t = getTree()) {
            transport.ensureConnected();

            // connecting, here or for an attempt that failed, may have moved the location, and the request has to follow
            // whether or not this tree is marked as in DFS; a share that is itself in DFS is sent the full path
            if (request != null && request.getPath() != null && loc.getDfsReferral() != null && isOnReferredShare(loc, session, t)) {
                final String path = loc.handleDFSReferral(loc.getDfsReferral(), request.getPath());
                request.setPath(path);
                setReferredPath(loc, request, path);
            }

            final String rpath = request != null ? request.getPath() : loc.getUNCPath();
            final String rfullpath =
                    request != null ? request.getFullUNCPath() : '\\' + loc.getServer() + '\\' + loc.getShare() + loc.getUNCPath();
            if (t.isInDomainDfs() || !t.isPossiblyDfs()) {
                if (!t.isInDomainDfs()) {
                    log.trace("Not in DFS");
                    return loc;
                }
                if (isOnReferredShare(loc, session, t)) {
                    // the location is already on this tree: the referrals recorded on it are keyed by the paths of
                    // others, and applying one would cut a link's length off a path that does not contain the link
                    if (!t.isDfs() || request != null && request.getPath() == null) {
                        return loc;
                    }
                    // a link further down the path, which the server has referred us on from
                    final DfsReferralData next =
                            this.ctx.getDfs().resolve(this.ctx, loc.getServerWithDfs(), loc.getShare(), loc.getUNCPath());
                    if (next != null) {
                        // it consumes the path on this share, not the one of the URL
                        loc.rebaseDfsPath();
                        followReferral(loc, session, t, request, rpath, next);
                    }
                    return loc;
                }
                // need to adjust request path
                DfsReferralData dr = t.getTreeReferral(rpath);
                if (dr == null && loc.getDfsReferral() != null && loc.getDfsReferral().getLink() != null) {
                    dr = t.getTreeReferral(loc.getDfsReferral().getLink());
                }
                if (dr != null) {
                    if (log.isDebugEnabled()) {
                        log.debug(String.format("Need to adjust request path %s (full: %s) -> %s", rpath, rfullpath, dr));
                    }
                    final String dunc = loc.handleDFSReferral(dr, rpath);
                    if (request != null) {
                        request.setPath(dunc);
                        setReferredPath(loc, request, dunc);
                    }
                    return loc;
                }

                // fallthrough to normal handling
                log.debug("No tree referral but in DFS");
            }

            if (request != null) {
                request.setFullUNCPath(session.getTargetDomain(), session.getTargetHost(), rfullpath);
            }

            // for standalone DFS we could be checking for a referral here, too
            // on a referred share that is not domain DFS, the link is one of that share and of its server
            final boolean moved = !t.isInDomainDfs() && loc.getDfsReferral() != null;
            DfsReferralData dr =
                    this.ctx.getDfs().resolve(this.ctx, moved ? loc.getServerWithDfs() : loc.getServer(), loc.getShare(), loc.getUNCPath());
            if (dr != null) {
                if (moved) {
                    loc.rebaseDfsPath();
                }
                if (log.isDebugEnabled()) {
                    log.debug("Resolved " + rfullpath + " -> " + dr);
                }

                followReferral(loc, session, t, request, rpath, dr);
                return loc;
            } else {
                // a request that names no path works on an open file or search, which has no referral of its own
                if (!t.isInDomainDfs() || request != null && request.getPath() == null || (request instanceof NtTransQuerySecurityDesc)
                        || (request instanceof SmbComClose) || (request instanceof SmbComFindClose2)) {
                    log.trace("Not in DFS");
                    return loc;
                }
                if (mayReconnect && loc.getDfsReferral() == null) {
                    // the tree is one a link led to for another location, and the referral that covered this one is no
                    // longer kept: ask from the URL again, and the server says which link the path is under
                    connectFromUrl(loc);
                    // connecting may have found a referral after all, and then the path has to follow it
                    return resolveDfs0(loc, request, false);
                }
                if (log.isDebugEnabled()) {
                    log.debug("No referral available for  " + rfullpath);
                }
                throw new CIFSException("No referral but in domain DFS " + rfullpath);
            }

        }
    }

    /* Connects what the URL names, leaving the current tree connected, as other locations may be using it. */
    private synchronized void connectFromUrl(final SmbResourceLocatorImpl loc) throws CIFSException {
        switchTree(null);
        try {
            connectHost(loc, loc.getServer()).close();
        } catch (final CIFSException e) {
            // as it is: the caller retries a lost connection and tells a refused login apart by its type
            throw e;
        } catch (final IOException e) {
            throw new CIFSException("Failed to connect to " + loc.getServer(), e);
        }
    }

    /* Rewrites the location and the request for a referral, and switches to the tree it names. */
    private void followReferral(final SmbResourceLocatorImpl loc, final SmbSessionImpl session, final SmbTreeImpl t,
            final RequestWithPath request, final String rpath, final DfsReferralData referral) throws CIFSException {
        final String dunc = loc.handleDFSReferral(referral, rpath);
        if (request != null) {
            request.setPath(dunc);
            setReferredPath(loc, request, dunc);
        }

        if (isTreeOf(session, t, referral.getServer(), referral.getShare())) {
            return;
        }
        // this should only happen for standalone roots or if the DC/domain root lookup failed
        IOException last;
        DfsReferralData dr = referral;
        do {
            if (log.isDebugEnabled()) {
                log.debug("Need to switch tree for " + dr);
            }
            try (SmbTreeHandleImpl nt = connectHost(loc, session.getTargetHost(), dr)) {
                log.debug("Switched tree");
                if (request != null && !referral.equals(loc.getDfsReferral())) {
                    // another target of the link answered, and the request has to name that one
                    final String unc = loc.getUNCPath();
                    final String answered = dunc.endsWith("\\") && !unc.endsWith("\\") ? unc + "\\" : unc;
                    request.setPath(answered);
                    setReferredPath(loc, request, answered);
                }
                return;
            } catch (final IOException e) {
                log.debug("Failed to connect tree", e);
                last = e;
            }
            dr = dr.next();
        } while (dr != referral);
        throw new CIFSException("All referral tree connections failed", last);
    }

    /*
     * A share that is in DFS is sent the full path, which has to be the one on that share and not the one that led
     * there: the server takes it relative to the share of the tree, so another file of the same name would answer.
     */
    private static void setReferredPath(final SmbResourceLocatorImpl loc, final RequestWithPath request, final String path) {
        request.setFullUNCPath(request.getDomain(), request.getServer(), "\\" + loc.getServerWithDfs() + "\\" + loc.getShare() + path);
    }

    /*
     * Whether the location is on the server and share the tree was referred to, so that the referrals recorded on the
     * tree do not apply to it. The files listed there carry the referral of their directory.
     */
    private static boolean isOnReferredShare(final SmbResourceLocatorImpl loc, final SmbSessionImpl session, final SmbTreeImpl t) {
        return isTreeOf(session, t, loc.getServerWithDfs(), loc.getShare());
    }

    /*
     * Whether the tree is not one the location can be asked for on: a referred location needs the share of one of the
     * targets of its link, an unreferred one on a tree that was not itself referred the share of its URL.
     */
    synchronized boolean isElsewhere(final SmbResourceLocatorImpl loc) {
        final SmbTreeImpl t = getTreeInternal();
        if (t == null) {
            return false;
        }
        final DfsReferralData first = loc.getDfsReferral();
        try (SmbSessionImpl session = t.getSession()) {
            if (first == null) {
                return !t.isInDomainDfs() && loc.getShare() != null && !isTreeOf(session, t, loc.getServer(), loc.getShare());
            }
            DfsReferralData target = first;
            do {
                if (isTreeOf(session, t, target.getServer(), target.getShare())) {
                    return false;
                }
                target = target.next();
            } while (target != null && target != first);
            return true;
        }
    }

    private static boolean isTreeOf(final SmbSessionImpl session, final SmbTreeImpl t, final String server, final String share) {
        return server != null && server.equalsIgnoreCase(session.getTargetHost()) && SmbUpcase.equalNames(t.getShare(), share);
    }

    /**
     * Use a exclusive connection for this tree
     *
     * If an exclusive connection is used the caller must make sure that the tree handle is kept alive,
     * otherwise the connection will be disconnected once the usage drops to zero.
     *
     * @param np
     *            whether to use an exclusive connection
     */
    void setNonPooled(final boolean np) {
        this.nonPooled = np;
    }

    /**
     * @return the currently connected tid
     */
    @SuppressWarnings("resource")
    public long getTreeId() {
        final SmbTreeImpl t = getTreeInternal();
        if (t == null) {
            return -1;
        }
        return t.getTreeNum();
    }

    /**
     *
     * Only call this method while holding a tree handle
     *
     * @return session that this file has been loaded through
     */
    @SuppressWarnings("resource")
    public SmbSessionImpl getSession() {
        final SmbTreeImpl t = getTreeInternal();
        if (t != null) {
            return t.getSession();
        }
        return null;
    }

    /**
     *
     * Only call this method while holding a tree handle
     *
     * @param cap
     * @return whether the capability is available
     * @throws SmbException
     */
    public boolean hasCapability(final int cap) throws SmbException {
        try (SmbSessionImpl s = getSession()) {
            if (s != null) {
                try (SmbTransportImpl transport = s.getTransport()) {
                    return transport.hasCapability(cap);
                }
            }
            throw new SmbException("Not connected");
        }
    }

    /**
     * Only call this method while holding a tree handle
     *
     * @return the connected tree type
     */
    public int getTreeType() {
        try (SmbTreeImpl t = getTree()) {
            return t.getTreeType();
        }
    }

    /**
     *
     * Only call this method while holding a tree handle
     *
     * @return the share we are connected to
     */
    public String getConnectedShare() {
        try (SmbTreeImpl t = getTree()) {
            return t.getShare();
        }
    }

    /**
     *
     * Only call this method while holding a tree handle
     *
     * @param other
     * @return whether the connection refers to the same tree
     */
    public boolean isSame(final SmbTreeConnection other) {
        try (SmbTreeImpl t1 = getTree(); SmbTreeImpl t2 = other.getTree()) {
            return t1 == t2;
        }
    }

}
