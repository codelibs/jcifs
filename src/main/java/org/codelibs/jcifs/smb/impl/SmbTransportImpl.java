/* org.codelibs.jcifs.smb smb client library in Java
 * Copyright (C) 2005  "Michael B. Allen" <jcifs at samba dot org>
 *                  "Eric Glass" <jcifs at samba dot org>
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

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.DfsReferralData;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.SmbTransport;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlock;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockResponse;
import org.codelibs.jcifs.smb.internal.RequestWithPath;
import org.codelibs.jcifs.smb.internal.SMBProtocolDecodingException;
import org.codelibs.jcifs.smb.internal.SMBSigningDigest;
import org.codelibs.jcifs.smb.internal.SmbNegotiation;
import org.codelibs.jcifs.smb.internal.SmbNegotiationResponse;
import org.codelibs.jcifs.smb.internal.dfs.DfsReferralDataImpl;
import org.codelibs.jcifs.smb.internal.dfs.DfsReferralRequestBuffer;
import org.codelibs.jcifs.smb.internal.dfs.DfsReferralResponseBuffer;
import org.codelibs.jcifs.smb.internal.dfs.Referral;
import org.codelibs.jcifs.smb.internal.smb1.AndXServerMessageBlock;
import org.codelibs.jcifs.smb.internal.smb1.ServerMessageBlock;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComSessionSetupAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComBlankResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComLockingAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComNegotiate;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComNegotiateResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndXResponse;
import org.codelibs.jcifs.smb.internal.smb1.trans.SmbComTransaction;
import org.codelibs.jcifs.smb.internal.smb1.trans.SmbComTransactionResponse;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2GetDfsReferral;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2GetDfsReferralResponse;
import org.codelibs.jcifs.smb.internal.smb2.CreditAdjustableRequest;
import org.codelibs.jcifs.smb.internal.smb2.RequestWithFileId;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2;
import org.codelibs.jcifs.smb.internal.smb2.Smb2TransformHeader;
import org.codelibs.jcifs.smb.internal.smb2.create.Smb2CreateRequest;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2Request;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2Response;
import org.codelibs.jcifs.smb.internal.smb2.Smb2Constants;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EncryptionContext;
import org.codelibs.jcifs.smb.internal.smb2.Smb2SymlinkErrorResponse;
import org.codelibs.jcifs.smb.internal.smb2.Smb3KeyDerivation;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2ReadResponse;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.Smb2IoctlRequest;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.Smb2IoctlResponse;
import org.codelibs.jcifs.smb.internal.smb2.lock.Smb2OplockBreakAcknowledgment;
import org.codelibs.jcifs.smb.internal.smb2.lock.Smb2OplockBreakNotification;
import org.codelibs.jcifs.smb.internal.smb2.nego.EncryptionNegotiateContext;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateRequest;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateResponse;
import org.codelibs.jcifs.smb.netbios.Name;
import org.codelibs.jcifs.smb.netbios.NbtException;
import org.codelibs.jcifs.smb.netbios.SessionRequestPacket;
import org.codelibs.jcifs.smb.netbios.SessionServicePacket;
import org.codelibs.jcifs.smb.util.Crypto;
import org.codelibs.jcifs.smb.util.Encdec;
import org.codelibs.jcifs.smb.util.Hexdump;
import org.codelibs.jcifs.smb.util.transport.Request;
import org.codelibs.jcifs.smb.util.transport.Response;
import org.codelibs.jcifs.smb.util.transport.Transport;
import org.codelibs.jcifs.smb.util.transport.TransportException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 *
 */
class SmbTransportImpl extends Transport implements SmbTransportInternal, SmbConstants {

    private static Logger log = LoggerFactory.getLogger(SmbTransportImpl.class);

    private boolean smb2 = false;
    private final InetAddress localAddr;
    private final int localPort;
    private final Address address;
    private volatile Socket socket;
    private int port;
    private final AtomicLong mid = new AtomicLong();
    private OutputStream out;
    private InputStream in;
    private final byte[] sbuf = new byte[1024]; /* small local buffer */
    private long sessionExpiration;
    private final List<SmbSessionImpl> sessions = new LinkedList<>();

    /**
     * Sessions indexed by their server-assigned id, for resolving the key of an inbound SMB2 TRANSFORM_HEADER.
     *
     * <p>
     * Deliberately a concurrent map rather than a scan of {@link #sessions} under the transport monitor: the receive
     * thread performs this lookup while a caller may be holding that monitor inside session setup, waiting for the
     * very response the receive thread is trying to deliver.
     * </p>
     */
    private final Map<Long, SmbSessionImpl> sessionsById = new ConcurrentHashMap<>();

    /** Decrypted payload of the transform message currently being dispatched, or null. */
    private byte[] transformPayload;

    /** NT_STATUS_USER_SESSION_DELETED */
    private static final int STATUS_USER_SESSION_DELETED = 0xC0000203;
    /** NT_STATUS_NETWORK_SESSION_EXPIRED */
    private static final int STATUS_NETWORK_SESSION_EXPIRED = 0xC000035C;

    /**
     * Whether {@link #transformPayload} was decrypted, as opposed to decompressed. Both leave the plaintext message in
     * {@link #transformPayload}, but only the first was authenticated: a compression transform header is no proof
     * that anything encrypted the message it carried.
     */
    private boolean transformEncrypted;

    /** Read cursor into {@link #transformPayload}. */
    private int transformPayloadOffset;

    private String tconHostName = null;

    private final CIFSContext transportContext;
    private final boolean signingEnforced;

    private SmbNegotiationResponse negotiated;

    private SMBSigningDigest digest;
    /** The SMB2 NEGOTIATE request the server saw, which SMB 3.0 and 3.0.2 validate on each tree connect. */
    private Smb2NegotiateRequest negotiateRequest;

    private final Semaphore credits = new Semaphore(1, true);
    /* counts the connections given up, so that a wait for a credit can tell that its own is gone */
    private final AtomicInteger abandonedConnections = new AtomicInteger();

    // A caller can stop waiting before or during a receive. Track the wire ids independently
    // of the caller's response objects, without retaining its buffers after an interrupt.
    private record PendingCredit(SMBSigningDigest digest, boolean encrypted, byte[] requestSignature) {
    }

    private final Map<Long, PendingCredit> pendingCredits = new ConcurrentHashMap<>();

    private final int desiredCredits = 512;

    private volatile byte[] preauthIntegrityHash = new byte[64];

    private final Object preauthLock = new Object();

    SmbTransportImpl(final CIFSContext tc, final Address address, final int port, final InetAddress localAddr, final int localPort,
            final boolean forceSigning) {
        this.transportContext = tc;

        this.signingEnforced = forceSigning || this.getContext().getConfig().isSigningEnforced();
        this.sessionExpiration = System.currentTimeMillis() + tc.getConfig().getSessionTimeout();

        this.address = address;
        this.port = port;
        this.localAddr = localAddr;
        this.localPort = localPort;

    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Transport#getResponseTimeout()
     */
    @Override
    protected int getResponseTimeout(final Request req) {
        if (req instanceof CommonServerMessageBlockRequest) {
            final Integer overrideTimeout = ((CommonServerMessageBlockRequest) req).getOverrideTimeout();
            if (overrideTimeout != null) {
                return overrideTimeout;
            }
        }
        return getContext().getConfig().getResponseTimeout();
    }

    @Override
    public Address getRemoteAddress() {
        return this.address;
    }

    @Override
    public String getRemoteHostName() {
        return this.tconHostName;
    }

    /**
     *
     * @return number of sessions on this transport
     */
    public int getNumSessions() {
        return this.sessions.size();
    }

    @Override
    public int getInflightRequests() {
        return this.response_map.size();
    }

    @Override
    public boolean isDisconnected() {
        final Socket s = this.socket;
        return super.isDisconnected() || s == null || s.isClosed();
    }

    @Override
    public boolean isFailed() {
        final Socket s = this.socket;
        return super.isFailed() || s == null || s.isClosed();
    }

    /**
     * Whether this transport is still to be connected: it was just created, or another caller is connecting it now,
     * and nothing has failed. {@link #isFailed()} is true for it as well, because it has no socket yet, but nothing
     * is wrong with it - it simply has nothing negotiated that could be checked.
     *
     * @return whether the transport has not connected yet and has not failed
     */
    boolean isConnectionPending() {
        final int st = this.state;
        // The worker can have decoded a response before connect accepts it, or even after a timeout.
        return st == 0 || st == 1;
    }

    /**
     * Whether a caller with this context and signing requirement would have created this transport the same way.
     *
     * @param tc the caller's context
     * @param forceSigning whether the caller enforces signing
     * @return whether the transport was created from the same configuration with the same signing requirement
     */
    boolean wasCreatedFor(final CIFSContext tc, final boolean forceSigning) {
        return this.transportContext.getConfig() == tc.getConfig()
                && this.signingEnforced == (forceSigning || tc.getConfig().isSigningEnforced());
    }

    @Override
    public boolean hasCapability(final int cap) throws SmbException {
        return getNegotiateResponse().haveCapabilitiy(cap);
    }

    /**
     * @return the negotiated
     * @throws SmbException
     */
    SmbNegotiationResponse getNegotiateResponse() throws SmbException {
        try {
            if (isConnectionPending() || this.negotiated == null) {
                connect(this.transportContext.getConfig().getResponseTimeout());
            }
        } catch (final IOException ioe) {
            throw new SmbException(ioe.getMessage(), ioe);
        }
        final SmbNegotiationResponse r = this.negotiated;
        if (r == null) {
            throw new SmbException("Connection did not complete, failed to get negotiation response");
        }
        return r;
    }

    /**
     * @return whether this is SMB2 transport
     * @throws SmbException
     */
    @Override
    public boolean isSMB2() throws SmbException {
        return !isConnectionPending() && this.smb2 || getNegotiateResponse() instanceof Smb2NegotiateResponse;
    }

    /**
     * @param digest
     */
    public void setDigest(final SMBSigningDigest digest) {
        this.digest = digest;
    }

    /**
     * @return the digest
     */
    public SMBSigningDigest getDigest() {
        return this.digest;
    }

    /**
     * @return the NEGOTIATE request of an SMB2 connection
     */
    Smb2NegotiateRequest getNegotiateRequest() {
        return this.negotiateRequest;
    }

    /**
     * @return the context associated with this transport connection
     */
    @Override
    public CIFSContext getContext() {
        return this.transportContext;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Transport#acquire()
     */
    @Override
    public SmbTransportImpl acquire() {
        return (SmbTransportImpl) super.acquire();
    }

    /**
     * @return the server's encryption key
     */
    @Override
    public byte[] getServerEncryptionKey() {
        if (isConnectionPending() || this.negotiated == null) {
            return null;
        }

        if (this.negotiated instanceof SmbComNegotiateResponse) {
            return ((SmbComNegotiateResponse) this.negotiated).getServerData().encryptionKey;
        }
        return null;
    }

    @Override
    public boolean isSigningOptional() throws SmbException {
        if (this.signingEnforced) {
            return false;
        }
        final SmbNegotiationResponse nego = getNegotiateResponse();
        return nego.isSigningNegotiated() && !nego.isSigningRequired();
    }

    @Override
    public boolean isSigningEnforced() throws SmbException {
        if (this.signingEnforced) {
            return true;
        }
        return getNegotiateResponse().isSigningRequired();
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.SmbTransport#unwrap(java.lang.Class)
     */
    @SuppressWarnings("unchecked")
    @Override
    public <T extends SmbTransport> T unwrap(final Class<T> type) {
        if (type.isAssignableFrom(this.getClass())) {
            return (T) this;
        }
        throw new ClassCastException();
    }

    /**
     *
     * @param tf
     * @return a session for the context
     */
    @Override
    public SmbSessionImpl getSmbSession(final CIFSContext tf) {
        return getSmbSession(tf, null, null);
    }

    /**
     *
     * @param tf
     *            context to use
     * @return a session for the context
     */
    @Override
    @SuppressWarnings("resource")
    public synchronized SmbSessionImpl getSmbSession(final CIFSContext tf, String targetHost, String targetDomain) {
        long now;

        if (log.isTraceEnabled()) {
            log.trace("Currently " + this.sessions.size() + " session(s) active for " + this);
        }

        if (targetHost != null) {
            targetHost = targetHost.toLowerCase(Locale.ROOT);
        }

        if (targetDomain != null) {
            targetDomain = targetDomain.toUpperCase(Locale.ROOT);
        }

        ListIterator<SmbSessionImpl> iter = this.sessions.listIterator();
        while (iter.hasNext()) {
            final SmbSessionImpl ssn = iter.next();
            if (ssn.matches(tf, targetHost, targetDomain)) {
                if (log.isTraceEnabled()) {
                    log.trace("Reusing existing session " + ssn);
                }
                return ssn.acquire();
            }
            if (log.isTraceEnabled()) {
                log.trace("Existing session " + ssn + " does not match " + tf.getCredentials());
            }
        }

        /* logoff old sessions */
        if (tf.getConfig().getSessionTimeout() > 0 && this.sessionExpiration < (now = System.currentTimeMillis())) {
            this.sessionExpiration = now + tf.getConfig().getSessionTimeout();
            iter = this.sessions.listIterator();
            while (iter.hasNext()) {
                final SmbSessionImpl ssn = iter.next();
                if (ssn.getExpiration() != null && ssn.getExpiration() < now && !ssn.isInUse()) {
                    if (log.isDebugEnabled()) {
                        log.debug("Closing session after timeout " + ssn);
                    }
                    ssn.logoff(false, false);
                }
            }
        }
        final SmbSessionImpl ssn = new SmbSessionImpl(tf, targetHost, targetDomain, this);
        if (log.isDebugEnabled()) {
            log.debug("Establishing new session " + ssn + " on " + this.name);
        }
        this.sessions.add(ssn);
        return ssn;
    }

    /**
     * Forgets a session that nobody uses.
     *
     * @param session the session to drop
     */
    synchronized void discardSession(final SmbSessionImpl session) {
        if (!session.isInUse()) {
            this.sessions.remove(session);
        }
    }

    boolean matches(final Address addr, final int prt, final InetAddress laddr, final int lprt, String hostName) {
        if (this.state == 5 || this.state == 6) {
            // don't reuse disconnecting/disconnected transports
            return false;
        }
        if (hostName == null) {
            hostName = addr.getHostName();
        }
        return (this.tconHostName == null || hostName.equalsIgnoreCase(this.tconHostName)) && addr.equals(this.address)
                && (prt == 0 || prt == this.port ||
                /* port 139 is ok if 445 was requested */
                        prt == 445 && this.port == 139)
                && (laddr == this.localAddr || laddr != null && laddr.equals(this.localAddr)) && lprt == this.localPort;
    }

    void ssn139() throws IOException {
        final CIFSContext tc = this.transportContext;
        final Name calledName = new Name(tc.getConfig(), this.address.firstCalledName(), 0x20, null);
        do {
            this.socket = createSocket();
            if (this.localAddr != null) {
                this.socket.bind(new InetSocketAddress(this.localAddr, this.localPort));
            }
            this.socket.connect(new InetSocketAddress(this.address.getHostAddress(), 139), tc.getConfig().getConnTimeout());
            this.socket.setSoTimeout(tc.getConfig().getSoTimeout());

            this.out = this.socket.getOutputStream();
            this.in = this.socket.getInputStream();

            final SessionServicePacket ssp = new SessionRequestPacket(tc.getConfig(), calledName, tc.getNameServiceClient().getLocalName());
            this.out.write(this.sbuf, 0, ssp.writeWireFormat(this.sbuf, 0));
            if (readn(this.in, this.sbuf, 0, 4) < 4) {
                try {
                    this.socket.close();
                } catch (final IOException ioe) {
                    log.debug("Failed to close socket", ioe);
                }
                throw new SmbException("EOF during NetBIOS session request");
            }
            switch (this.sbuf[0] & 0xFF) {
            case SessionServicePacket.POSITIVE_SESSION_RESPONSE:
                if (log.isDebugEnabled()) {
                    log.debug("session established ok with " + this.address);
                }
                return;
            case SessionServicePacket.NEGATIVE_SESSION_RESPONSE:
                final int errorCode = this.in.read() & 0xFF;
                switch (errorCode) {
                case NbtException.CALLED_NOT_PRESENT:
                case NbtException.NOT_LISTENING_CALLED:
                    this.socket.close();
                    break;
                default:
                    throw new NbtException(NbtException.ERR_SSN_SRVC, errorCode);
                }
                break;
            case -1:
                throw new NbtException(NbtException.ERR_SSN_SRVC, NbtException.CONNECTION_REFUSED);
            default:
                throw new NbtException(NbtException.ERR_SSN_SRVC, 0);
            }
        } while ((calledName.name = this.address.nextCalledName(tc)) != null);

        throw new IOException("Failed to establish session with " + this.address);
    }

    private SmbNegotiation negotiate(int prt) throws IOException {
        /*
         * We cannot use Transport.sendrecv() yet because
         * the Transport thread is not setup until doConnect()
         * returns and we want to suppress all communication
         * until we have properly negotiated.
         */
        synchronized (this.inLock) {
            if (prt == 139) {
                ssn139();
            } else {
                if (prt == 0) {
                    prt = DEFAULT_PORT; // 445
                }

                this.socket = createSocket();
                if (this.localAddr != null) {
                    this.socket.bind(new InetSocketAddress(this.localAddr, this.localPort));
                }
                this.socket.connect(new InetSocketAddress(this.address.getHostAddress(), prt),
                        this.transportContext.getConfig().getConnTimeout());
                this.socket.setSoTimeout(this.transportContext.getConfig().getSoTimeout());

                this.out = this.socket.getOutputStream();
                this.in = this.socket.getInputStream();
            }

            if (this.credits.drainPermits() == 0) {
                log.debug("It appears we previously lost some credits");
            }

            if (this.smb2 || this.getContext().getConfig().isUseSMB2OnlyNegotiation()) {
                log.debug("Using SMB2 only negotiation");
                return negotiate2(null);
            }

            final SmbComNegotiate comNeg = new SmbComNegotiate(getContext().getConfig(), this.signingEnforced);
            final int n = negotiateWrite(comNeg, true);
            negotiatePeek();

            if (this.smb2) {
                final Smb2NegotiateResponse r = new Smb2NegotiateResponse(getContext().getConfig());
                r.decode(this.sbuf, 4);
                r.received();

                if (r.getDialectRevision() == Smb2Constants.SMB2_DIALECT_ANY) {
                    return negotiate2(r);
                } else if (r.getDialectRevision() != Smb2Constants.SMB2_DIALECT_0202) {
                    throw new CIFSException("Server returned invalid dialect verison in multi protocol negotiation");
                }

                final int permits = r.getInitialCredits();
                if (permits > 0) {
                    this.credits.release(permits);
                }
                Arrays.fill(this.sbuf, (byte) 0);
                return new SmbNegotiation(new Smb2NegotiateRequest(getContext().getConfig(),
                        this.signingEnforced ? Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED
                                : Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED),
                        r, null, null);
            }
            if (this.getContext().getConfig().getMinimumVersion().isSMB2()) {
                throw new CIFSException("Server does not support SMB2");
            }
            SmbNegotiationResponse resp = new SmbComNegotiateResponse(getContext());
            resp.decode(this.sbuf, 4);
            resp.received();

            if (log.isTraceEnabled()) {
                log.trace(resp.toString());
                log.trace(Hexdump.toHexString(this.sbuf, 4, n));
            }

            final int permits = resp.getInitialCredits();
            if (permits > 0) {
                this.credits.release(permits);
            }
            Arrays.fill(this.sbuf, (byte) 0);
            return new SmbNegotiation(comNeg, resp, null, null);
        }
    }

    /**
     * @return
     * @throws IOException
     */
    private int negotiateWrite(final CommonServerMessageBlockRequest req, final boolean setmid) throws IOException {
        if (setmid) {
            makeKey(req);
        } else {
            req.setMid(0);
            this.mid.set(1);
        }
        final int n = req.encode(this.sbuf, 4);
        Encdec.enc_uint32be(n & 0xFFFF, this.sbuf, 0); /* 4 byte ssn msg header */

        if (log.isTraceEnabled()) {
            log.trace(req.toString());
            log.trace(Hexdump.toHexString(this.sbuf, 4, n));
        }

        this.out.write(this.sbuf, 0, 4 + n);
        this.out.flush();
        log.trace("Wrote negotiate request");
        return n;
    }

    /**
     * @throws SocketException
     * @throws IOException
     */
    private void negotiatePeek() throws SocketException, IOException {
        /*
         * Note the Transport thread isn't running yet so we can
         * read from the socket here.
         */
        try {
            this.socket.setSoTimeout(this.transportContext.getConfig().getConnTimeout());
            if (peekKey() == null) { /* try to read header */
                throw new IOException("transport closed in negotiate");
            }
        } finally {
            this.socket.setSoTimeout(this.transportContext.getConfig().getSoTimeout());
        }
        final int size = Encdec.dec_uint16be(this.sbuf, 2) & 0xFFFF;
        if (size < 33 || 4 + size > this.sbuf.length) {
            throw new IOException("Invalid payload size: " + size);
        }
        final int hdrSize = this.smb2 ? Smb2Constants.SMB2_HEADER_LENGTH : SMB1_HEADER_LENGTH;
        readFully(this.sbuf, 4 + hdrSize, size - hdrSize);
        log.trace("Read negotiate response");
    }

    /**
     * @param first
     * @param n
     * @return
     * @throws IOException
     * @throws SocketException
     * @throws InterruptedException
     */
    private SmbNegotiation negotiate2(final Smb2NegotiateResponse first) throws IOException, SocketException {
        final int size = 0;

        final int securityMode = getRequestSecurityMode(first);

        // further negotiation needed
        final Smb2NegotiateRequest smb2neg = new Smb2NegotiateRequest(getContext().getConfig(), securityMode);
        Smb2NegotiateResponse r = null;
        byte[] negoReqBuffer = null;
        byte[] negoRespBuffer = null;
        try {
            smb2neg.setRequestCredits(Math.max(1, this.desiredCredits - this.credits.availablePermits()));

            final int reqLen = negotiateWrite(smb2neg, first != null);
            final boolean doPreauth = getContext().getConfig().getMaximumVersion().atLeast(DialectVersion.SMB311);
            if (doPreauth) {
                negoReqBuffer = new byte[reqLen];
                System.arraycopy(this.sbuf, 4, negoReqBuffer, 0, reqLen);
            }

            negotiatePeek();

            r = smb2neg.initResponse(getContext());
            // MS-SMB2 3.2.5.2: the preauth hash covers the whole reply as received, which a server may make longer than
            // the structures in it
            r.setReadSize(Encdec.dec_uint16be(this.sbuf, 2) & 0xFFFF);
            final int respLen = r.decode(this.sbuf, 4);
            r.received();

            if (doPreauth) {
                negoRespBuffer = new byte[respLen];
                System.arraycopy(this.sbuf, 4, negoRespBuffer, 0, respLen);
            } else {
                negoReqBuffer = null;
            }

            if (log.isTraceEnabled()) {
                log.trace(r.toString());
                log.trace(Hexdump.toHexString(this.sbuf, 4, size));
            }
            return new SmbNegotiation(smb2neg, r, negoReqBuffer, negoRespBuffer);
        } finally {
            int grantedCredits = r != null ? r.getGrantedCredits() : 0;
            if (grantedCredits == 0) {
                grantedCredits = 1;
            }
            this.credits.release(grantedCredits);
            Arrays.fill(this.sbuf, (byte) 0);
        }
    }

    /**
     * Connect the transport
     *
     * @throws SmbException
     */
    @Override
    public boolean ensureConnected() throws SmbException {
        try {
            return super.connect(this.transportContext.getConfig().getResponseTimeout());
        } catch (final TransportException te) {
            throw new SmbException("Failed to connect: " + this.address, te);
        }

    }

    @Override
    protected void doConnect() throws IOException {
        // A timed-out worker may already have read part or all of the previous negotiation.
        this.smb2 = false;
        this.mid.set(0);
        if (this.negotiated != null) {
            this.negotiated = null;
            this.tconHostName = null;
            this.preauthIntegrityHash = new byte[64];
        }
        try {
            connectAndNegotiate();
        } catch (final IOException | RuntimeException | Error e) {
            closeFailedSocket(e);
            throw e;
        }
    }

    // The transport is not connected yet, so disconnect() cannot release this socket.
    private void closeFailedSocket(final Throwable failure) {
        final Socket failed = this.socket;
        this.socket = null;
        this.in = null;
        this.out = null;
        if (failed != null) {
            try {
                failed.close();
            } catch (final IOException e) {
                failure.addSuppressed(e);
            }
        }
    }

    private void connectAndNegotiate() throws IOException {
        /*
         * Negotiate Protocol Request / Response
         */
        if (log.isDebugEnabled()) {
            log.debug("Connecting in state " + this.state + " addr " + this.address.getHostAddress());
        }

        SmbNegotiation resp;
        try {
            resp = negotiate(this.port);
        } catch (final IOException ce) {
            if (Thread.currentThread().isInterrupted() || !getContext().getConfig().isPort139FailoverEnabled()) {
                throw ce;
            }
            closeFailedSocket(ce);
            final int altPort = this.port == 0 || this.port == DEFAULT_PORT ? 139 : DEFAULT_PORT;
            this.smb2 = false;
            this.mid.set(0);
            resp = negotiate(altPort);
            this.port = altPort;
        }

        if (resp == null || resp.getResponse() == null) {
            throw new SmbException("Failed to connect.");
        }

        if (log.isDebugEnabled()) {
            log.debug("Negotiation response on " + this.name + " :" + resp);
        }

        if (!resp.getResponse().isValid(getContext(), resp.getRequest())) {
            throw new SmbException("This client is not compatible with the server.");
        }

        final boolean serverRequireSig = resp.getResponse().isSigningRequired();
        final boolean serverEnableSig = resp.getResponse().isSigningEnabled();
        if (log.isDebugEnabled()) {
            log.debug("Signature negotiation enforced " + this.signingEnforced + " (server " + serverRequireSig + ") enabled "
                    + this.getContext().getConfig().isSigningEnabled() + " (server " + serverEnableSig + ")");
        }

        /* Adjust negotiated values */
        this.tconHostName = this.address.getHostName();
        this.negotiated = resp.getResponse();
        this.negotiateRequest = resp.getRequest() instanceof final Smb2NegotiateRequest smb2Request ? smb2Request : null;
        if (resp.getResponse().getSelectedDialect().atLeast(DialectVersion.SMB311)) {
            updatePreauthHash(resp.getRequestRaw());
            updatePreauthHash(resp.getResponseRaw());
            if (log.isDebugEnabled()) {
                log.debug("Preauth hash after negotiate " + Hexdump.toHexString(this.preauthIntegrityHash));
            }
        }
    }

    protected synchronized void doDisconnect(final boolean hard) throws IOException {
        doDisconnect(hard, false);
    }

    @Override
    protected void connectionLost() {
        abandonCreditWaits();
    }

    /*
     * Wakes whoever waits for a credit: nothing grants one on a connection that is gone, and the next one is made by
     * another transport, or starts its credits over.
     */
    private void abandonCreditWaits() {
        synchronized (this.abandonedConnections) {
            this.abandonedConnections.incrementAndGet();
            this.credits.drainPermits();
            this.credits.release(Integer.MAX_VALUE / 2);
        }
    }

    @Override
    protected synchronized boolean doDisconnect(final boolean hard, final boolean inUse) throws IOException {
        final ListIterator<SmbSessionImpl> iter = this.sessions.listIterator();
        boolean wasInUse = false;
        final long l = getUsageCount();
        if ((inUse ? l != 1 : l > 0)) {
            log.warn("Disconnecting transport while still in use " + this + ": " + this.sessions);
            wasInUse = true;
        }

        if (log.isDebugEnabled()) {
            log.debug("Disconnecting transport " + this);
        }

        try {
            if (log.isTraceEnabled()) {
                log.trace("Currently " + this.sessions.size() + " session(s) active for " + this);
            }
            while (iter.hasNext()) {
                @SuppressWarnings("resource")
                final SmbSessionImpl ssn = iter.next();
                try {
                    wasInUse |= ssn.logoff(hard, false);
                } catch (final Exception e) {
                    log.debug("Failed to close session", e);
                } finally {
                    iter.remove();
                }
            }

            if (this.socket != null) {
                this.socket.shutdownOutput();
                this.out.close();
                this.in.close();
                this.socket.close();
                log.trace("Socket closed");
            } else {
                log.trace("Not yet initialized");
            }
        } catch (final Exception e) {
            log.debug("Exception in disconnect", e);
        } finally {
            // Cleared only here: the tree-disconnect and logoff above still have to resolve their session in
            // order to encrypt themselves on an encrypted session.
            this.sessionsById.clear();
            this.pendingCredits.clear();
            this.socket = null;
            this.digest = null;
            this.tconHostName = null;
            this.transportContext.getTransportPool().removeTransport(this);
            // after the logoff above, which needs credits of its own
            abandonCreditWaits();
        }
        return wasInUse;
    }

    @Override
    protected long makeKey(final Request request) throws IOException {
        // MS-SMB2 3.2.4.1.3: a request owns one message id for every credit it charges, not one per request. Taking
        // a single id for a multi-credit request leaves the server expecting ids that never arrive, and it stops
        // answering once its receive window has moved past them. The charge is stamped by setupRequest before this
        // runs, so it is already zero on a connection that never negotiated multi-credit.
        final long charge = request instanceof final ServerMessageBlock2 smb2Request ? Math.max(1, smb2Request.getCreditCharge()) : 1;
        long m = this.mid.getAndAdd(charge);
        if (!this.smb2) {
            m = m % 32000;
        }
        ((CommonServerMessageBlock) request).setMid(m);
        return m;
    }

    @Override
    protected Long peekKey() throws IOException {
        this.transformPayload = null;
        this.transformEncrypted = false;
        this.transformPayloadOffset = 0;
        do {
            if (readn(this.in, this.sbuf, 0, 4) < 4) {
                return null;
            }
        } while (this.sbuf[0] == (byte) 0x85); /* Dodge NetBIOS keep-alive */
        /* read smb header */
        if (readn(this.in, this.sbuf, 4, SmbConstants.SMB1_HEADER_LENGTH) < SmbConstants.SMB1_HEADER_LENGTH) {
            return null;
        }

        if (log.isTraceEnabled()) {
            log.trace("New data read: " + this);
            log.trace(Hexdump.toHexString(this.sbuf, 4, 32));
        }

        for (;;) {
            /*
             * 01234567
             * 00SSFSMB
             * 0 - 0's
             * S - size of payload
             * FSMB - 0xFF SMB magic #
             */

            if (this.sbuf[0] == (byte) 0x00 && this.sbuf[4] == (byte) 0xFE && this.sbuf[5] == (byte) 'S' && this.sbuf[6] == (byte) 'M'
                    && this.sbuf[7] == (byte) 'B') {
                this.smb2 = true;
                // also read the rest of the header
                final int lenDiff = Smb2Constants.SMB2_HEADER_LENGTH - SmbConstants.SMB1_HEADER_LENGTH;
                if (readn(this.in, this.sbuf, 4 + SmbConstants.SMB1_HEADER_LENGTH, lenDiff) < lenDiff) {
                    return null;
                }
                return (long) Encdec.dec_uint64le(this.sbuf, 28);
            }

            if (this.sbuf[0] == (byte) 0x00 && this.sbuf[4] == (byte) 0xFD && this.sbuf[5] == (byte) 'S' && this.sbuf[6] == (byte) 'M'
                    && this.sbuf[7] == (byte) 'B') {
                // SMB2 TRANSFORM_HEADER: the message id to dispatch on is inside the ciphertext, so the whole
                // message has to be read and decrypted before a key can be returned.
                return peekTransformedKey();
            }

            if (this.sbuf[0] == (byte) 0x00 && this.sbuf[4] == (byte) 0xFC && this.sbuf[5] == (byte) 'S' && this.sbuf[6] == (byte) 'M'
                    && this.sbuf[7] == (byte) 'B') {
                // SMB2 COMPRESSION_TRANSFORM_HEADER, for the same reason as the encrypted case: the
                // message id is inside the compressed data.
                return peekCompressedKey();
            }

            if (this.sbuf[0] == (byte) 0x00 && this.sbuf[1] == (byte) 0x00 && this.sbuf[4] == (byte) 0xFF && this.sbuf[5] == (byte) 'S'
                    && this.sbuf[6] == (byte) 'M' && this.sbuf[7] == (byte) 'B') {
                break; /* all good (SMB) */
            }

            /* out of phase maybe? */
            /* inch forward 1 byte and try again */
            for (int i = 0; i < 35; i++) {
                log.warn("Possibly out of phase, trying to resync " + Hexdump.toHexString(this.sbuf, 0, 16));
                this.sbuf[i] = this.sbuf[i + 1];
            }
            int b = this.in.read();
            if (b == -1) {
                return null;
            }
            this.sbuf[35] = (byte) b;
        }

        /*
         * Unless key returned is null or invalid Transport.loop() always
         * calls doRecv() after and no one else but the transport thread
         * should call doRecv(). Therefore it is ok to expect that the data
         * in sbuf will be preserved for copying into BUF in doRecv().
         */

        return (long) Encdec.dec_uint16le(this.sbuf, 34) & 0xFFFF;
    }

    // A configured transfer can exceed the fixed buffer pool. Keep the pool small for
    // ordinary requests and bound larger allocations by the negotiated transfer size.
    private int smb2MessageLimit(final boolean sending) {
        final int pooled = getContext().getConfig().getMaximumBufferSize();
        if (this.negotiated == null) {
            return pooled;
        }
        final int payload = sending ? this.negotiated.getSendBufferSize() : this.negotiated.getReceiveBufferSize();
        return Math.min(0xFFFFFF, Math.max(pooled, payload + Smb2Constants.TRANSFER_HEADROOM));
    }

    @Override
    protected void doSend(final Request request) throws IOException {

        CommonServerMessageBlock smb = (CommonServerMessageBlock) request;
        int required = 0;
        if (request instanceof final ServerMessageBlock2Request<?> first) {
            required = 4; // Direct TCP header
            for (ServerMessageBlock2Request<?> part = first; part != null; part = part.getNext()) {
                required += part.size();
            }
        }
        final boolean pooled = required <= getContext().getConfig().getMaximumBufferSize();
        final byte[] buffer = pooled ? getContext().getBufferCache().getBuffer() : new byte[required];
        try {
            // synchronize around encode and write so that the ordering for SMB1 signing can be maintained
            synchronized (this.outLock) {
                final int n = smb.encode(buffer, 4);
                // The direct TCP session message length is 24 bits wide (MS-SMB2 2.1). Masking it to 16 leaves a
                // message of exactly 64 KiB announcing a length of zero, and everything after it on the connection
                // is then read from the wrong offset.
                Encdec.enc_uint32be(n & 0xFFFFFF, buffer, 0); /* 4 byte session message header */
                if (log.isTraceEnabled()) {
                    do {
                        log.trace(smb.toString());
                    } while (smb instanceof AndXServerMessageBlock && (smb = ((AndXServerMessageBlock) smb).getAndx()) != null);
                    log.trace(Hexdump.toHexString(buffer, 4, n));

                }
                /*
                 * For some reason this can sometimes get broken up into another
                 * "NBSS Continuation Message" frame according to WireShark
                 */

                try {
                    if (smb instanceof final ServerMessageBlock2 smb2Message && smb2Message.isEncrypt()) {
                        writeEncrypted(smb2Message, buffer, n);
                    } else {
                        this.out.write(buffer, 0, 4 + n);
                        this.out.flush();
                    }
                } catch (final SocketException e) {
                    // the message did not go out whole, so this is a lost connection like any other to retry
                    throw new TransportException("Failed to send on " + this.name, e);
                }
            }
        } finally {
            if (pooled) {
                getContext().getBufferCache().releaseBuffer(buffer);
            }
        }
    }

    /**
     * Wraps an already-encoded SMB2 message (including any compounded messages) in an SMB2 TRANSFORM_HEADER and
     * writes it.
     *
     * <p>
     * Called with {@link #outLock} held. The encoded message starts at {@code buffer[4]}; there is not enough room
     * ahead of it for the 52-byte transform header, so the wrapped message is built separately.
     * </p>
     */
    private void writeEncrypted(final ServerMessageBlock2 message, final byte[] buffer, final int n) throws IOException {
        final long sessionId = message.getSessionId();
        final SmbSessionImpl session = getSessionById(sessionId);
        if (session == null) {
            final String unknown = "Cannot encrypt request for unknown session 0x" + Long.toHexString(sessionId);
            // the sessions go with the connection, so on a lost one this is that loss
            throw isDisconnected() ? new TransportException(unknown) : new IOException(unknown);
        }
        final Smb2EncryptionContext encryptionContext = session.getEncryptionContext();
        if (encryptionContext == null) {
            throw new IOException("Encryption is required but session 0x" + Long.toHexString(sessionId) + " has no encryption context");
        }

        // Encrypt straight into the frame so that the session header and the wrapped message reach the socket in
        // a single write, as they do on the unencrypted path.
        final int wireLength = Smb2TransformHeader.TRANSFORM_HEADER_SIZE + n;
        final byte[] framed = new byte[4 + wireLength];
        framed[0] = 0;
        framed[1] = (byte) (wireLength >> 16);
        framed[2] = (byte) (wireLength >> 8);
        framed[3] = (byte) wireLength;

        try {
            encryptionContext.encryptMessage(buffer, 4, n, sessionId, framed, 4);
        } catch (final CIFSException e) {
            throw new IOException("Failed to encrypt message", e);
        }

        this.out.write(framed, 0, framed.length);
        this.out.flush();
    }

    @SuppressWarnings("unchecked")
    public <T extends CommonServerMessageBlockResponse> T sendrecv(final CommonServerMessageBlockRequest request, T response,
            final Set<RequestParam> params) throws IOException {
        response = setupResponses(request, response);
        requireEncryptedReplies(request);

        CommonServerMessageBlockRequest curHead = request;

        // Samba 3.6 before 3.6.13 signs only the last reply of a compound (Samba bug 9585). SMB 2.0.2 is all
        // it speaks, so send each command of a signed 2.0.2 chain on its own and verify every reply.
        final boolean splitSigned202 = this.negotiated instanceof final Smb2NegotiateResponse nego
                && nego.getSelectedDialect() == DialectVersion.SMB202 && request.getDigest() != null;

        int maxSize = this.smb2 ? smb2MessageLimit(true) : getContext().getConfig().getMaximumBufferSize();
        if (request instanceof final ServerMessageBlock2 smb2Request && smb2Request.isEncrypt()) {
            // The wrapped message must still fit: the transform header is prepended to the whole compound chain.
            maxSize -= Smb2TransformHeader.TRANSFORM_HEADER_SIZE;
        }

        // sending in parts cuts the chain apart, and whoever sends the request again needs it whole
        final List<CommonServerMessageBlockRequest> parts = new ArrayList<>();
        for (CommonServerMessageBlockRequest part = request; part != null; part = part.getNext()) {
            parts.add(part);
        }
        try {
            while (curHead != null) {
                CommonServerMessageBlockRequest nextHead = null;
                int totalSize = 0;
                CommonServerMessageBlockRequest last = null;
                CommonServerMessageBlockRequest chain = curHead;
                while (chain != null) {
                    final int size = chain.size();
                    final int cost = chain.getCreditCost();
                    final CommonServerMessageBlockRequest next = chain.getNext();
                    if (log.isTraceEnabled()) {
                        log.trace(String.format("%s costs %d avail %d (%s)", chain.getClass().getName(), cost,
                                this.credits.availablePermits(), this.name));
                    }
                    final boolean canChain = next == null || (!splitSigned202 && chain.allowChain(next));
                    if (canChain && totalSize + size < maxSize && this.credits.tryAcquire(cost)) {
                        totalSize += size;
                        last = chain;
                        chain = next;
                    } else if (last == null && totalSize + size > maxSize) {
                        throw new SmbException(String.format("Request size %d exceeds allowable size %d: %s", size, maxSize, chain));
                    } else if (last == null) {
                        // don't have enough credits/space for the first request, block until available
                        // for space there is nothing we can do, callers need to make sure that a single message fits

                        try {
                            // A server can grant fewer credits than one full read or write needs, and waiting for
                            // the full cost then never succeeds. So whenever the full cost is not available, take
                            // what there is - at least one credit - and shorten the transfer to it. The caller
                            // carries on with the rest.
                            final CreditAdjustableRequest adjustable =
                                    chain == request && next == null && chain instanceof final CreditAdjustableRequest c
                                            && c.getCreditCharge() > 1 && c.isCreditAdjustmentAllowed() ? c : null;
                            final int required = adjustable == null ? cost : 1;
                            final int connection = this.abandonedConnections.get();
                            // nothing grants a credit on a lost connection: go without one, and let sending report the loss
                            if (isConnectionLost()) {
                                log.debug("Not waiting for credits on a lost connection");
                            } else if (params.contains(RequestParam.NO_TIMEOUT)) {
                                this.credits.acquire(required);
                            } else if (!this.credits.tryAcquire(required, getResponseTimeout(chain), TimeUnit.MILLISECONDS)) {
                                throw new SmbException("Failed to acquire credits in time");
                            }
                            if (connection != this.abandonedConnections.get()) {
                                throw new TransportException("Connection lost while waiting for a credit");
                            }
                            if (adjustable != null) {
                                // Reserve any extras without blocking while holding the first credit.
                                int extra = Math.min(cost - 1, this.credits.availablePermits());
                                while (extra > 0 && !this.credits.tryAcquire(extra)) {
                                    extra = Math.min(extra - 1, this.credits.availablePermits());
                                }
                                adjustable.limitToCredits(1 + extra);
                            }
                            totalSize += size;
                            // split off first request

                            synchronized (chain) {
                                final CommonServerMessageBlockRequest snext = chain.split();
                                nextHead = snext;
                                if (log.isDebugEnabled() && snext != null) {
                                    log.debug("Insufficient credits, send only first " + chain + " next is " + snext);
                                }
                            }
                            break;
                        } catch (final InterruptedException e) {
                            final InterruptedIOException ie = new InterruptedIOException("Interrupted while acquiring credits");
                            ie.initCause(e);
                            throw ie;
                        }
                    } else {
                        // not enough credits available or too big, split
                        if (log.isDebugEnabled()) {
                            log.debug("Not enough credits, split at " + last);
                        }
                        synchronized (last) {
                            nextHead = last.split();
                        }
                        break;
                    }
                }

                // Request at least the cost of the commands actually sent, including after a split.
                int n = 0;
                int totalCost = 0;
                for (CommonServerMessageBlockRequest part = curHead; part != null; part = part.getNext()) {
                    n++;
                    totalCost += part.getCreditCost();
                }
                final int reqCredits = Math.max(totalCost, this.desiredCredits - this.credits.availablePermits() - n + 1);
                if (log.isTraceEnabled()) {
                    log.trace("Request credits " + reqCredits);
                }
                curHead.setRequestCredits(reqCredits);

                CommonServerMessageBlockResponse resp = curHead.getResponse();
                if (log.isTraceEnabled()) {
                    log.trace("Sending " + curHead);
                }
                resp = super.sendrecv(curHead, resp, params);

                if (!checkStatus(curHead, resp)) {
                    if (log.isDebugEnabled()) {
                        log.debug("Breaking on error " + resp);
                    }
                    break;
                }

                if (nextHead != null) {
                    // prepare remaining
                    // (e.g. set session/tree/fileid returned by the previous requests)
                    resp.prepare(nextHead);
                }
                curHead = nextHead;
            }
        } finally {
            rejoin(parts);
        }

        if (!response.isReceived()) {
            throw new IOException("No response", response.getException());
        }
        return response;

    }

    /**
     * Puts a compound request that was sent in parts back together.
     *
     * @param parts the requests of the chain, in the order they were chained
     */
    private static void rejoin(final List<CommonServerMessageBlockRequest> parts) {
        boolean opens = false;
        for (int i = 1; i < parts.size(); i++) {
            opens |= parts.get(i - 1) instanceof Smb2CreateRequest;
            if (parts.get(i - 1) instanceof final ServerMessageBlock2 previous && parts.get(i - 1).getNext() == null
                    && parts.get(i) instanceof final ServerMessageBlock2 next) {
                previous.chain(next);
            }
            // an id that a CREATE ahead of it handed on was that of a file opened by this attempt only
            if (opens && parts.get(i) instanceof final RequestWithFileId named) {
                named.setFileId(Smb2Constants.UNSPECIFIED_FILEID);
            }
        }
    }

    /**
     * Records on each response whether the request it answers goes out encrypted, so that the receive side can
     * refuse a reply that arrives in the clear.
     */
    private static void requireEncryptedReplies(final CommonServerMessageBlockRequest request) {
        for (CommonServerMessageBlockRequest cur = request; cur != null; cur = cur.getNext()) {
            if (cur instanceof final ServerMessageBlock2 smb2Request && smb2Request.isEncrypt()
                    && cur.getResponse() instanceof final ServerMessageBlock2Response smb2Response) {
                smb2Response.setEncryptedReplyRequired(true);
            }
        }
    }

    /**
     * Refuses a reply in the clear to a request that was sent encrypted.
     *
     * <p>
     * An encrypted request carries no signature, so nothing else authenticates the reply (the signature check is
     * skipped for it). The transport is torn down, as for a message that fails to decrypt.
     * </p>
     *
     * <p>
     * A server that no longer knows the session may not be able to encrypt, and says so in the clear; those two statuses are what
     * {@link SmbSessionImpl#send} turns into a re-authentication, so they stay accepted. Neither carries a payload.
     * That a server in that state cannot encrypt is an assumption made for compatibility, not something verified: it
     * is the only reason these two are exempt.
     * </p>
     *
     * @param response
     *            the response about to be decoded
     * @param header
     *            its SMB2 header
     */
    private void checkReplyIsEncrypted(final ServerMessageBlock2Response response, final byte[] header) throws IOException {
        if (!response.isEncryptedReplyRequired() || isDispatchingEncrypted()) {
            return;
        }
        final int status = Encdec.dec_uint32le(header, 8);
        if (isSessionLost(status)) {
            return;
        }
        throw new IOException(String.format("Reply 0x%08x to an encrypted request arrived in the clear (%s)", status, response));
    }

    /** The two statuses a server that no longer knows the session reports, see {@link #checkReplyIsEncrypted}. */
    private static boolean isSessionLost(final int status) {
        return status == STATUS_USER_SESSION_DELETED || status == STATUS_NETWORK_SESSION_EXPIRED;
    }

    private <T extends CommonServerMessageBlockResponse> T setupResponses(final CommonServerMessageBlockRequest request, T response)
            throws IOException {
        if (request instanceof org.codelibs.jcifs.smb.internal.Request) {
            if (response == null) {
                response = (T) ((org.codelibs.jcifs.smb.internal.Request<?>) request).initResponse(getContext());
            } else if (isSMB2()) {
                throw new IOException("Should not provide response argument for SMB2");
            }
        } else if (request instanceof AndXServerMessageBlock curReq && response instanceof AndXServerMessageBlock curResp) {
            do {
                curReq.setResponse(curResp);

                final ServerMessageBlock nextReq = curReq.getAndx();
                if (nextReq == null) {
                    break;
                }
                final ServerMessageBlock nextResp = curResp.getAndx();
                nextReq.setResponse(nextReq);

                if (!(nextReq instanceof AndXServerMessageBlock) || !(nextResp instanceof AndXServerMessageBlock)) {
                    break;
                }
                curReq = (AndXServerMessageBlock) nextReq;
                curResp = (AndXServerMessageBlock) nextResp;

            } while (true);
        } else {
            request.setResponse(response);
        }
        if (response == null) {
            throw new IOException("Invalid response");
        }
        return response;
    }

    @Override
    protected <T extends Response> boolean handleIntermediate(final Request request, final T response) {
        if (!this.smb2) {
            return false;
        }
        final ServerMessageBlock2Request<?> req = (ServerMessageBlock2Request<?>) request;
        final ServerMessageBlock2Response resp = (ServerMessageBlock2Response) response;
        synchronized (resp) {
            if (resp.isAsync() && !resp.isAsyncHandled() && resp.getStatus() == NtStatus.NT_STATUS_PENDING && resp.getAsyncId() != 0) {
                resp.setAsyncHandled(true);
                req.setAsyncId(resp.getAsyncId());
                final Long exp = resp.getExpiration();
                if (exp != null) {
                    resp.setExpiration(System.currentTimeMillis() + getResponseTimeout(request));
                }
                if (log.isDebugEnabled()) {
                    log.debug("Have intermediate reply " + response);
                }

                return true;
            }
        }
        return false;
    }

    protected void doSend0(final Request request) throws IOException {
        try {
            doSend(request);
        } catch (final IOException ioe) {
            log.warn("send failed", ioe);
            try {
                disconnect(true);
            } catch (final IOException ioe2) {
                ioe.addSuppressed(ioe2);
                log.error("disconnect failed", ioe2);
            }
            throw ioe;
        }
    }

    /**
     * Reads and decrypts a complete SMB2 TRANSFORM_HEADER message, then presents the plaintext to the normal
     * receive path.
     *
     * <p>
     * On return {@link #sbuf} holds a synthetic NetBIOS header plus the decrypted SMB2 header, and
     * {@link #transformPayload} holds the whole decrypted message, so {@code doRecvSMB2} can proceed unchanged.
     * </p>
     *
     * @return the message id of the decrypted message, or null at end of stream
     */
    private Long peekTransformedKey() throws IOException {
        final int size = Encdec.dec_uint16be(this.sbuf, 2) & 0xFFFF | (this.sbuf[1] & 0xFF) << 16;
        final int minSize = Smb2TransformHeader.TRANSFORM_HEADER_SIZE + Smb2Constants.SMB2_HEADER_LENGTH;
        final int maximumBufferSize = smb2MessageLimit(false);
        if (size < minSize || size > maximumBufferSize + Smb2TransformHeader.TRANSFORM_HEADER_SIZE) {
            throw new IOException("Invalid transform message size: " + size);
        }

        final byte[] wire = new byte[size];
        // peekKey has already pulled the NetBIOS header plus the first 32 bytes of the transform header.
        System.arraycopy(this.sbuf, 4, wire, 0, SmbConstants.SMB1_HEADER_LENGTH);
        final int remaining = size - SmbConstants.SMB1_HEADER_LENGTH;
        if (readn(this.in, wire, SmbConstants.SMB1_HEADER_LENGTH, remaining) < remaining) {
            return null;
        }

        final long sessionId = SMBUtil.readInt8(wire, 44);
        final SmbSessionImpl session = getSessionById(sessionId);
        final Smb2EncryptionContext encryptionContext = session != null ? session.getEncryptionContext() : null;
        if (encryptionContext == null) {
            // Most likely a late response for a session that has just been logged off. The frame has been read in
            // full, so it can be dropped on its own; failing the transport here would take down every other
            // session sharing it. A message that fails to decrypt is treated as fatal below.
            log.warn("Discarding encrypted message for unknown session 0x" + Long.toHexString(sessionId));
            return discardTransformedMessage();
        }

        final byte[] plaintext;
        try {
            plaintext = encryptionContext.decryptMessage(wire);
        } catch (final CIFSException e) {
            throw new IOException("Failed to decrypt message for session 0x" + Long.toHexString(sessionId), e);
        }

        if (plaintext.length < Smb2Constants.SMB2_HEADER_LENGTH) {
            throw new IOException("Decrypted message is shorter than an SMB2 header");
        }
        if (plaintext[0] != (byte) 0xFE || plaintext[1] != (byte) 'S' || plaintext[2] != (byte) 'M' || plaintext[3] != (byte) 'B') {
            throw new IOException("Decrypted message is not an SMB2 message");
        }

        // MS-SMB2 3.2.5.1.1: the session id in the decrypted header must equal the one in the transform header.
        // A transport multiplexes sessions and message ids are transport-global, so without this check a message
        // decrypted under one session's key could be dispatched to a request issued on another.
        final long innerSessionId = SMBUtil.readInt8(plaintext, 40);
        if (innerSessionId != sessionId) {
            throw new IOException("Transform header session id 0x" + Long.toHexString(sessionId)
                    + " does not match decrypted header session id 0x" + Long.toHexString(innerSessionId));
        }

        this.smb2 = true;
        this.transformPayload = plaintext;
        this.transformEncrypted = true;
        this.transformPayloadOffset = Smb2Constants.SMB2_HEADER_LENGTH;

        // Present the plaintext exactly as an unencrypted message would have arrived.
        this.sbuf[0] = 0;
        this.sbuf[1] = (byte) (plaintext.length >> 16);
        this.sbuf[2] = (byte) (plaintext.length >> 8);
        this.sbuf[3] = (byte) plaintext.length;
        System.arraycopy(plaintext, 0, this.sbuf, 4, Smb2Constants.SMB2_HEADER_LENGTH);

        return (long) Encdec.dec_uint64le(this.sbuf, 28);
    }

    /**
     * Reads and decompresses a complete SMB2 COMPRESSION_TRANSFORM_HEADER message, then presents the original
     * message to the normal receive path, exactly as {@link #peekTransformedKey()} does for an encrypted one.
     *
     * <p>
     * Every failure here throws rather than skipping the frame. MS-SMB2 3.2.5.1.1.2 requires the connection to be
     * dropped when a compressed message cannot be read, and the reason is the stream rather than the message: a
     * frame that cannot be decompressed cannot be measured either, so there is no way to find where the next one
     * begins.
     * </p>
     *
     * @return the message id of the decompressed message, or null at end of stream
     */
    private Long peekCompressedKey() throws IOException {
        final int headerSize = org.codelibs.jcifs.smb.internal.smb2.compress.Smb2CompressionTransformHeader.HEADER_SIZE;
        final int size = Encdec.dec_uint16be(this.sbuf, 2) & 0xFFFF | (this.sbuf[1] & 0xFF) << 16;
        final int maximumBufferSize = smb2MessageLimit(false);
        if (size < headerSize + Smb2Constants.SMB2_HEADER_LENGTH || size > maximumBufferSize + headerSize) {
            throw new IOException("Invalid compressed message size: " + size);
        }

        final byte[] wire = new byte[size];
        // peekKey has already pulled the NetBIOS header plus the first 32 bytes of the frame.
        System.arraycopy(this.sbuf, 4, wire, 0, SmbConstants.SMB1_HEADER_LENGTH);
        final int remaining = size - SmbConstants.SMB1_HEADER_LENGTH;
        if (readn(this.in, wire, SmbConstants.SMB1_HEADER_LENGTH, remaining) < remaining) {
            return null;
        }

        final byte[] original;
        try {
            final org.codelibs.jcifs.smb.internal.smb2.compress.Smb2CompressionTransformHeader header =
                    org.codelibs.jcifs.smb.internal.smb2.compress.Smb2CompressionTransformHeader.decode(wire, 0, size);
            if (header.isChained()) {
                throw new IOException("Server sent a chained compressed message, which this client does not negotiate");
            }
            if (!isNegotiatedCompression(header.getAlgorithm())) {
                throw new IOException("Server compressed with algorithm " + header.getAlgorithm() + ", which was not negotiated");
            }
            if (header.getOriginalSize() > maximumBufferSize) {
                throw new IOException("Compressed message claims to expand to " + header.getOriginalSize() + " bytes");
            }

            // Everything between the header and Offset travels uncompressed, and the
            // compressed segment follows it. Handing the declared size to the decompressor
            // is what makes a misreading of either field an error rather than corruption:
            // it produces the wrong number of bytes and says so.
            final int dataStart = headerSize + header.getOffset();
            final byte[] segment = org.codelibs.jcifs.smb.internal.smb2.compress.PlainLz77.decompress(wire, dataStart, size - dataStart,
                    header.getOriginalSize());
            original = new byte[header.getOffset() + segment.length];
            System.arraycopy(wire, headerSize, original, 0, header.getOffset());
            System.arraycopy(segment, 0, original, header.getOffset(), segment.length);
        } catch (final SMBProtocolDecodingException e) {
            throw new IOException("Failed to decompress message", e);
        }

        if (original.length < Smb2Constants.SMB2_HEADER_LENGTH) {
            throw new IOException("Decompressed message is shorter than an SMB2 header");
        }
        if (original[0] != (byte) 0xFE || original[1] != (byte) 'S' || original[2] != (byte) 'M' || original[3] != (byte) 'B') {
            throw new IOException("Decompressed message is not an SMB2 message");
        }

        this.smb2 = true;
        this.transformPayload = original;
        this.transformEncrypted = false;
        this.transformPayloadOffset = Smb2Constants.SMB2_HEADER_LENGTH;

        // Present it exactly as an uncompressed message would have arrived.
        this.sbuf[0] = 0;
        this.sbuf[1] = (byte) (original.length >> 16);
        this.sbuf[2] = (byte) (original.length >> 8);
        this.sbuf[3] = (byte) original.length;
        System.arraycopy(original, 0, this.sbuf, 4, Smb2Constants.SMB2_HEADER_LENGTH);

        return (long) Encdec.dec_uint64le(this.sbuf, 28);
    }

    /**
     * Whether an inbound message may be compressed with the given algorithm.
     *
     * @param algorithm the algorithm named in the compression transform header
     * @return true only when that algorithm was agreed during negotiation
     */
    private boolean isNegotiatedCompression(final int algorithm) throws SmbException {
        if (getNegotiateResponse() instanceof final Smb2NegotiateResponse resp) {
            final int[] negotiated = resp.getCompressionAlgorithms();
            if (negotiated != null) {
                for (final int candidate : negotiated) {
                    if (candidate == algorithm) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Drops a fully-read transform message that could not be routed, without disturbing the stream.
     *
     * <p>
     * Returns a key that cannot match an outstanding request, so the transport loop hands it to {@code doSkip},
     * which then finds an empty payload and skips nothing.
     * </p>
     */
    private Long discardTransformedMessage() {
        this.smb2 = true;
        this.transformPayload = new byte[0];
        this.transformEncrypted = false;
        this.transformPayloadOffset = 0;
        this.sbuf[0] = 0;
        this.sbuf[1] = 0;
        this.sbuf[2] = 0;
        this.sbuf[3] = (byte) Smb2Constants.SMB2_HEADER_LENGTH;
        Arrays.fill(this.sbuf, 4, 4 + Smb2Constants.SMB2_HEADER_LENGTH, (byte) 0);
        return Long.MIN_VALUE;
    }

    /**
     * Reads exactly the given number of bytes of the message being received. A connection that ends first has not
     * delivered the message, and what did arrive must not be taken for it.
     */
    private void readFully(final byte[] dst, final int off, final int len) throws IOException {
        if (readMessageBytes(dst, off, len) < len) {
            throw new EOFException("Connection closed in the middle of a message");
        }
    }

    /**
     * Reads message bytes from the decrypted transform payload when one is being dispatched, otherwise from the
     * socket.
     */
    private int readMessageBytes(final byte[] dst, final int off, final int len) throws IOException {
        if (this.transformPayload == null) {
            return readn(this.in, dst, off, len);
        }
        if (len < 0 || this.transformPayloadOffset + len > this.transformPayload.length) {
            throw new IOException("Truncated transform payload");
        }
        if (off + len > dst.length) {
            throw new IOException("Transform payload does not fit the receive buffer");
        }
        System.arraycopy(this.transformPayload, this.transformPayloadOffset, dst, off, len);
        this.transformPayloadOffset += len;
        return len;
    }

    /**
     * Skips message bytes in the decrypted transform payload when one is being dispatched, otherwise in the socket.
     */
    private void skipMessageBytes(final long count) throws IOException {
        if (!isDispatchingTransformed()) {
            long remaining = count;
            while (remaining > 0) {
                final long skipped = this.in.skip(remaining);
                if (skipped > 0) {
                    remaining -= skipped;
                } else if (this.in.read() < 0) {
                    throw new EOFException("Truncated SMB message");
                } else {
                    remaining--;
                }
            }
            return;
        }
        this.transformPayloadOffset = (int) Math.min(this.transformPayload.length, this.transformPayloadOffset + count);
    }

    /**
     * @return whether the message currently being dispatched arrived inside a transform header, encrypted or
     *         compressed, and so is read from {@link #transformPayload} rather than from the stream
     */
    private boolean isDispatchingTransformed() {
        return this.transformPayload != null;
    }

    /**
     * @return whether the message currently being dispatched arrived encrypted, and so was authenticated by its AEAD
     *         tag rather than by a signature
     */
    private boolean isDispatchingEncrypted() {
        return this.transformPayload != null && this.transformEncrypted;
    }

    // must be synchronized with peekKey
    @Override
    protected void doRecv(final Response response) throws IOException {
        final CommonServerMessageBlock resp = (CommonServerMessageBlock) response;
        this.negotiated.setupResponse(response);
        try {
            if (this.smb2) {
                doRecvSMB2(resp);
            } else {
                doRecvSMB1(resp);
            }
        } catch (final Exception e) {
            log.warn("Failure decoding message, disconnecting transport", e);
            // The whole chain, so that a caller already past the first response does not wait for one that will
            // never be read.
            for (CommonServerMessageBlockResponse cur = (CommonServerMessageBlockResponse) resp; cur != null; cur = cur.getNextResponse()) {
                cur.exception(e);
            }
            throw e;
        } finally {
            this.transformPayload = null;
            this.transformEncrypted = false;
            this.transformPayloadOffset = 0;
        }
    }

    /**
     * @param response
     * @throws IOException
     * @throws SMBProtocolDecodingException
     */
    private void doRecvSMB2(final CommonServerMessageBlock response) throws IOException, SMBProtocolDecodingException {
        int size = Encdec.dec_uint16be(this.sbuf, 2) & 0xFFFF | (this.sbuf[1] & 0xFF) << 16;
        if (size < Smb2Constants.SMB2_HEADER_LENGTH + 1) {
            throw new IOException("Invalid payload size: " + size);
        }

        if (this.sbuf[0] != (byte) 0x00 || this.sbuf[4] != (byte) 0xFE || this.sbuf[5] != (byte) 'S' || this.sbuf[6] != (byte) 'M'
                || this.sbuf[7] != (byte) 'B') {
            throw new IOException("Houston we have a synchronization problem");
        }

        int nextCommand = Encdec.dec_uint32le(this.sbuf, 4 + 20);
        final int maximumBufferSize = smb2MessageLimit(false);
        final int msgSize = nextCommand != 0 ? nextCommand : size;
        if (msgSize > maximumBufferSize) {
            throw new IOException(String.format("Message size %d exceeds maxiumum buffer size %d", msgSize, maximumBufferSize));
        }

        ServerMessageBlock2Response cur = (ServerMessageBlock2Response) response;
        // The largest command in a compound response can come after the first.
        final int required = Math.min(size, maximumBufferSize);
        final boolean pooled = required <= getContext().getConfig().getMaximumBufferSize();
        final byte[] buffer = pooled ? getContext().getBufferCache().getBuffer() : new byte[required];
        try {
            int rl = nextCommand != 0 ? nextCommand : size;

            // read and decode first
            System.arraycopy(this.sbuf, 4, buffer, 0, Smb2Constants.SMB2_HEADER_LENGTH);
            readFully(buffer, Smb2Constants.SMB2_HEADER_LENGTH, rl - Smb2Constants.SMB2_HEADER_LENGTH);

            checkReplyIsEncrypted(cur, buffer);
            if (isDispatchingEncrypted()) {
                // An encrypted message is authenticated by its AEAD tag and is not signed
                // (MS-SMB2 3.1.4.1); verifying a signature over an unsigned header would fail.
                cur.setDigest(null);
            }

            cur.setReadSize(rl);
            int len = cur.decode(buffer, 0);

            if (len > rl) {
                throw new IOException(String.format("WHAT? ( read %d decoded %d ): %s", rl, len, cur));
            }
            if (nextCommand != 0 && len > nextCommand) {
                throw new IOException("Overlapping commands");
            }
            size -= rl;

            while (size > 0 && nextCommand != 0) {
                cur = (ServerMessageBlock2Response) cur.getNextResponse();
                if (cur == null) {
                    log.warn("Response not properly set up");
                    skipMessageBytes(size);
                    break;
                }

                // read next header
                readFully(buffer, 0, Smb2Constants.SMB2_HEADER_LENGTH);
                nextCommand = Encdec.dec_uint32le(buffer, 20);

                if ((nextCommand != 0 ? nextCommand > maximumBufferSize : size > maximumBufferSize)) {
                    throw new IOException(String.format("Message size %d exceeds maxiumum buffer size %d",
                            nextCommand != 0 ? nextCommand : size, maximumBufferSize));
                }

                rl = nextCommand != 0 ? nextCommand : size;

                if (log.isDebugEnabled()) {
                    log.debug(String.format("Compound next command %d read size %d remain %d", nextCommand, rl, size));
                }

                checkReplyIsEncrypted(cur, buffer);
                cur.setReadSize(rl);
                readFully(buffer, Smb2Constants.SMB2_HEADER_LENGTH, rl - Smb2Constants.SMB2_HEADER_LENGTH);

                len = cur.decode(buffer, 0, true);
                if (len > rl) {
                    throw new IOException(String.format("WHAT? ( read %d decoded %d ): %s", rl, len, cur));
                }
                if (nextCommand != 0 && len > nextCommand) {
                    throw new IOException("Overlapping commands");
                }
                size -= rl;
            }
        } finally {
            if (pooled) {
                getContext().getBufferCache().releaseBuffer(buffer);
            }
        }
    }

    /**
     * @param resp
     * @throws IOException
     * @throws SMBProtocolDecodingException
     */
    private void doRecvSMB1(final CommonServerMessageBlock resp) throws IOException, SMBProtocolDecodingException {
        final byte[] buffer = getContext().getBufferCache().getBuffer();
        try {
            System.arraycopy(this.sbuf, 0, buffer, 0, 4 + SMB1_HEADER_LENGTH);
            final int size = Encdec.dec_uint16be(buffer, 2) & 0xFFFF;
            if (size < SMB1_HEADER_LENGTH + 1 || 4 + size > Math.min(0xFFFF, getContext().getConfig().getMaximumBufferSize())) {
                throw new IOException("Invalid payload size: " + size);
            }
            final int errorCode = Encdec.dec_uint32le(buffer, 9) & 0xFFFFFFFF;
            // the whole message is read before any of it is decoded, so that its signature is checked before anything
            // of it is used
            readFully(buffer, 4 + SMB1_HEADER_LENGTH, size - SMB1_HEADER_LENGTH);
            if (resp instanceof final ServerMessageBlock smb1) {
                smb1.setReceivedLength(size);
            }
            resp.decode(buffer, 4);

            if (resp.getCommand() == ServerMessageBlock.SMB_COM_READ_ANDX
                    && (errorCode == 0 || errorCode == NtStatus.NT_STATUS_BUFFER_OVERFLOW)) {
                // overflow indicator normal for pipe
                final SmbComReadAndXResponse r = (SmbComReadAndXResponse) resp;
                if (r.getDataLength() > 0) {
                    if (r.getDataOffset() < SMB1_HEADER_LENGTH || r.getDataOffset() + r.getDataLength() > size) {
                        throw new IOException("Read reply data lies outside the message");
                    }
                    // nothing is copied once the caller has stopped waiting, as the array is the caller's again by then
                    r.copyData(buffer, 4 + r.getDataOffset());
                }
            }
        } finally {
            getContext().getBufferCache().releaseBuffer(buffer);
        }
    }

    @Override
    protected void doSkip(final Long key) throws IOException {
        try {
            doSkip0(key);
        } finally {
            this.transformPayload = null;
            this.transformEncrypted = false;
            this.transformPayloadOffset = 0;
        }
    }

    private void doSkip0(final Long key) throws IOException {
        synchronized (this.inLock) {
            // peekKey has already consumed the header. Only discard the remainder of this frame,
            // even if the socket also holds data for subsequent requests.
            final int size = Encdec.dec_uint32be(this.sbuf, 0) & 0xFFFFFF;
            final int headerSize = this.smb2 ? Smb2Constants.SMB2_HEADER_LENGTH : SmbConstants.SMB1_HEADER_LENGTH;
            if (size < headerSize) {
                throw new IOException("Invalid payload size: " + size);
            }
            final Response notification = createNotification(key);
            if (notification != null) {
                log.debug("Parsing notification");
                // Only a message that is not part of a compound chain is read in full before it is decoded. In a
                // chain, decoding stops with the rest of the chain still unread, so a failure there has to stay
                // fatal - carrying on would read every later message from the wrong offset.
                final boolean standalone = !this.smb2 || Encdec.dec_uint32le(this.sbuf, 4 + 20) == 0;
                try {
                    doRecv(notification);
                    handleNotification(notification);
                } catch (final SMBProtocolDecodingException | RuntimeException e) {
                    if (!standalone) {
                        throw e;
                    }
                    // The whole message is read before it is decoded, so the stream is already at the next one
                    // and only this notification is lost. Nothing is waiting on it, whereas failing here would
                    // take down the connection along with every request in flight on every session sharing it.
                    log.warn("Ignoring a notification that could not be handled", e);
                }
                return;
            }
            log.warn("Skipping message {}", key);
            // Not only when this message id is owed: STATUS_PENDING settles the first command of a compound while the
            // commands behind it in the final reply are still owed.
            if (this.smb2 && !this.pendingCredits.isEmpty()) {
                skipSmb2Reply(size);
            } else {
                skipMessageBytes(size - headerSize);
                if (!this.smb2) {
                    returnCredits(key, 1);
                }
            }
        }
    }

    @Override
    protected void unregisterResponse(final Request request, final Response response) {
        // Transactions do not acquire a permit here. An async request has already
        // returned its credits with STATUS_PENDING.
        if (request instanceof SmbComTransaction || !(request instanceof CommonServerMessageBlockRequest smb) || smb.isResponseAsync()) {
            super.unregisterResponse(request, response);
            return;
        }
        // Pair with received(), which notifies under this same monitor. Publish the
        // id before removing the mapping so a late reply cannot miss both paths.
        synchronized (response) {
            if (response.isReceived()) {
                this.credits.release(response.getGrantedCredits());
            } else if (!isDisconnected()) {
                final PendingCredit pending = response instanceof ServerMessageBlock2Response reply
                        ? new PendingCredit(reply.getDigest(), reply.isEncryptedReplyRequired(), reply.getRequestSignature())
                        : new PendingCredit(null, false, null);
                this.pendingCredits.put(response.getMid(), pending);
            }
            super.unregisterResponse(request, response);
        }
    }

    @Override
    protected boolean isComplete(final Response response) {
        // a transaction reads as received from its first part on
        return super.isComplete(response)
                && !(response instanceof final SmbComTransactionResponse transaction && transaction.hasMoreElements());
    }

    @Override
    protected void responseReceived(final Response response) {
        super.responseReceived(response);
        for (Response part = response; part != null; part = part.getNextResponse()) {
            if (part instanceof ServerMessageBlock2Response smb && smb.isAsync() && smb.getStatus() == NtStatus.NT_STATUS_PENDING) {
                // A final reply can overwrite the interim grant before the waiter
                // wakes. Account for it here, before reading another frame.
                this.pendingCredits.remove(part.getMid());
                this.credits.release(part.getGrantedCredits());
            } else if (part.isReceived() && !this.pendingCredits.isEmpty()) {
                // The receiver already looked up the response when its caller
                // stopped waiting. In that case doSkip never sees the reply.
                returnCredits(part.getMid(), part.getGrantedCredits());
            }
        }
    }

    private void returnCredits(final long mid, final int granted) {
        if (this.pendingCredits.remove(mid) != null && granted > 0) {
            this.credits.release(granted);
        }
    }

    private void skipSmb2Reply(int remaining) throws IOException {
        final int header = Smb2Constants.SMB2_HEADER_LENGTH;
        for (;;) {
            final int next = Encdec.dec_uint32le(this.sbuf, 4 + 20);
            if (next != 0 && (next < header || (next & 7) != 0 || next > remaining - header)) {
                throw new IOException("Invalid compound offset: " + next);
            }
            final long mid = Encdec.dec_uint64le(this.sbuf, 4 + 24);
            final PendingCredit pending = this.pendingCredits.get(mid);
            final int size = next == 0 ? remaining : next;
            final int status = Encdec.dec_uint32le(this.sbuf, 4 + 8);
            // A discarded reply is held to the same rules as one that is waited for.
            if (pending != null && pending.encrypted() && !isDispatchingEncrypted() && !isSessionLost(status)) {
                throw new IOException("Unencrypted reply to an encrypted request");
            }
            final boolean interim =
                    (this.sbuf[4 + 16] & ServerMessageBlock2.SMB2_FLAGS_ASYNC_COMMAND) != 0 && status == NtStatus.NT_STATUS_PENDING;
            final var config = getContext().getConfig();
            if (pending != null && pending.digest() != null && !isDispatchingEncrypted() && !interim
                    && (config.isRequireSecureNegotiate() || status == NtStatus.NT_STATUS_SUCCESS)
                    && !ServerMessageBlock2Response.mayBeUnsigned(status, this.sbuf, 4, pending.requestSignature())) {
                // A discarded signed reply still changes the credit balance. Verify
                // the complete command, including any compound padding, first.
                if (size > Math.max(config.getMaximumBufferSize(), (long) config.getMaximumTransferSize() + 4096)) {
                    throw new IOException("Oversized signed SMB2 reply");
                }
                final byte[] message = new byte[size];
                System.arraycopy(this.sbuf, 4, message, 0, header);
                if (readMessageBytes(message, header, size - header) != size - header) {
                    throw new EOFException("Truncated signed SMB2 reply");
                }
                if (pending.digest().verify(message, 0, size, 0, null)) {
                    throw new IOException("Invalid signature on discarded SMB2 reply");
                }
            } else {
                skipMessageBytes(size - header);
            }
            returnCredits(mid, Encdec.dec_uint16le(this.sbuf, 4 + 14) & 0xFFFF);
            if (next == 0) {
                return;
            }
            remaining -= next;
            if (readMessageBytes(this.sbuf, 4, header) != header) {
                throw new EOFException("Truncated SMB2 compound header");
            }
            if (this.sbuf[4] != (byte) 0xFE || this.sbuf[5] != 'S' || this.sbuf[6] != 'M' || this.sbuf[7] != 'B') {
                throw new IOException("Invalid SMB2 compound header");
            }
        }
    }

    /**
     * @param notification
     */
    protected void handleNotification(final Response notification) {
        if (notification instanceof final Smb2OplockBreakNotification brk) {
            handleBreak(brk);
            return;
        }
        log.info("Received notification " + notification);
    }

    /**
     * Answers an oplock break, MS-SMB2 3.2.5.19.1.
     *
     * <p>
     * A break names nothing but a file id. Its own header is no help - the TreeId is always zero and the SessionId is
     * zero on several servers - so the open is found in the session open tables and the acknowledgement is sent on
     * that open's own tree, which is what gives it the right session and tree id. A break naming an open we do not
     * have is ignored, as the specification requires.
     * </p>
     *
     * @param brk the break notification
     */
    private void handleBreak(final Smb2OplockBreakNotification brk) {
        if (brk.isLeaseBreak()) {
            // jcifs never asks for a lease, so it holds no lease state to give up.
            log.info("Ignoring a lease break for a lease that was never requested: " + brk);
            return;
        }

        final byte[] fileId = brk.getFileId();
        final SmbFileHandleImpl open = findOpen(brk.getSessionId(), fileId);
        if (open == null) {
            log.debug("Ignoring an oplock break naming an open we do not have: " + brk);
            return;
        }

        if (!open.hasOplock()) {
            // 3.2.5.19.1 stops processing for an open that holds no oplock, and nothing may be recorded from the
            // notification either: it is not authenticated, so taking a level from it would let a server raise what
            // this open appears to hold and make the next break answerable. Every ordinary open is in this state,
            // because jcifs asks for no oplock.
            log.debug("Ignoring an oplock break for an open that holds no oplock: " + brk);
            return;
        }

        final byte newOplockLevel = brk.getOplockLevel();
        final boolean acknowledge = Smb2OplockBreakAcknowledgment.isRequired(open.getOplockLevel(), newOplockLevel);
        open.setOplockLevel(newOplockLevel);
        if (acknowledge) {
            acknowledgeBreak(open, fileId, newOplockLevel);
        } else if (log.isDebugEnabled()) {
            log.debug("Oplock break needs no acknowledgement: " + brk);
        }
    }

    /**
     * Finds the open a break names.
     *
     * @param sessionId the session id the notification carried, which is zero on several servers
     * @param fileId    the file id the notification named
     * @return the open, or null if no session of this connection has it
     */
    private SmbFileHandleImpl findOpen(final long sessionId, final byte[] fileId) {
        if (sessionId != 0) {
            final SmbSessionImpl session = getSessionById(sessionId);
            if (session != null) {
                // The server named the session, so only its opens are candidates. File ids are unique within a
                // session, not across them, so searching the others could match an unrelated open.
                return session.getOpen(fileId);
            }
        }
        for (final SmbSessionImpl session : this.sessionsById.values()) {
            final SmbFileHandleImpl open = session.getOpen(fileId);
            if (open != null) {
                return open;
            }
        }
        return null;
    }

    /**
     * Sends the acknowledgement, off the receive thread.
     *
     * <p>
     * An acknowledgement draws a reply, and waiting for one here would stop the loop that reads it; it would also
     * hold up every other session sharing the connection while it waited. The tree is acquired here rather than in
     * the worker so that the open cannot go away in between.
     * </p>
     */
    private void acknowledgeBreak(final SmbFileHandleImpl open, final byte[] fileId, final byte oplockLevel) {
        final SmbTreeHandleImpl tree;
        try {
            tree = open.getTree();
        } catch (final RuntimeException e) {
            log.debug("Open went away before its oplock break could be acknowledged", e);
            return;
        }

        final Thread worker = new Thread(() -> {
            try (SmbTreeHandleImpl th = tree) {
                th.send(new Smb2OplockBreakAcknowledgment(getContext().getConfig(), fileId, oplockLevel), RequestParam.NO_RETRY);
            } catch (final Exception e) {
                // 3.2.5.19.3: an acknowledgement the server refuses leaves the open holding no oplock at all.
                open.dropOplock();
                log.warn("Failed to acknowledge an oplock break", e);
            }
        }, "jcifs-oplock-break-ack");
        worker.setDaemon(true);
        try {
            worker.start();
        } catch (final Throwable t) {
            // The worker releases the tree once it runs. If it never runs - the machine is out of threads - nothing
            // else would, and the tree connection would be pinned for the life of the connection.
            tree.release();
            throw t;
        }
    }

    /**
     * @param key
     * @return
     * @throws SmbException
     */
    protected Response createNotification(final Long key) throws SmbException {
        if (key == null) {
            // no valid header
            return null;
        }
        if (this.smb2) {
            if (key != -1) {
                return null;
            }
            final int cmd = Encdec.dec_uint16le(this.sbuf, 4 + 12) & 0xFFFF;
            if (cmd == 0x12) {
                return new Smb2OplockBreakNotification(getContext().getConfig());
            }
        } else {
            if (key != 0xFFFF) {
                return null;
            }
            final int cmd = this.sbuf[4 + 4];
            if (cmd == 0x24) {
                return new SmbComLockingAndX(getContext().getConfig());
            }
        }
        return null;
    }

    boolean checkStatus(final ServerMessageBlock req, final ServerMessageBlock resp) throws SmbException {
        boolean cont = false;
        if (resp.getErrorCode() == 0x30002) {
            // if using DOS error codes this indicates a DFS referral
            resp.setErrorCode(NtStatus.NT_STATUS_PATH_NOT_COVERED);
        } else {
            resp.setErrorCode(SmbException.getStatusByCode(resp.getErrorCode()));
        }
        switch (resp.getErrorCode()) {
        case NtStatus.NT_STATUS_SUCCESS:
            cont = true;
            break;
        case NtStatus.NT_STATUS_ACCESS_DENIED:
        case NtStatus.NT_STATUS_WRONG_PASSWORD:
        case NtStatus.NT_STATUS_LOGON_FAILURE:
        case NtStatus.NT_STATUS_ACCOUNT_RESTRICTION:
        case NtStatus.NT_STATUS_INVALID_LOGON_HOURS:
        case NtStatus.NT_STATUS_INVALID_WORKSTATION:
        case NtStatus.NT_STATUS_PASSWORD_EXPIRED:
        case NtStatus.NT_STATUS_ACCOUNT_DISABLED:
        case NtStatus.NT_STATUS_ACCOUNT_LOCKED_OUT:
        case NtStatus.NT_STATUS_TRUSTED_DOMAIN_FAILURE:
            throw new SmbAuthException(resp.getErrorCode());
        case 0xC00000BB: // NT_STATUS_NOT_SUPPORTED
            throw new SmbUnsupportedOperationException();
        case NtStatus.NT_STATUS_PATH_NOT_COVERED:
            // samba fails to report the proper status for some operations
        case 0xC00000A2: // NT_STATUS_MEDIA_WRITE_PROTECTED
            checkReferral(resp, req.getPath(), req);
        case NtStatus.NT_STATUS_BUFFER_OVERFLOW:
            break; /* normal for DCERPC named pipes */
        case NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED:
            if (req instanceof SmbComSessionSetupAndX) {
                return cont; /* normal for NTLMSSP, and the reply carries only a challenge */
            }
            break; /* what the DOS error code for more data maps to */
        default:
            if (log.isDebugEnabled()) {
                log.debug("Error code: 0x" + Hexdump.toHexString(resp.getErrorCode(), 8) + " for " + req.getClass().getSimpleName());
            }
            throw new SmbException(resp.getErrorCode(), null);
        }
        if (resp.isVerifyFailed()) {
            throw new SMBSignatureValidationException("Signature verification failed.");
        }
        return cont;
    }

    /**
     * @param request
     * @param response
     * @throws SmbException
     */
    boolean checkStatus2(final ServerMessageBlock2 req, final Response resp) throws SmbException {
        // Nothing in a reply that did not verify is to be acted on, its status included
        if (resp.isVerifyFailed()) {
            throw new SMBSignatureValidationException("Signature verification failed.");
        }
        // A failure marks the whole chain received, including the responses that were never decoded
        if (resp.getException() != null) {
            throw new SmbException("Failed to read the reply", resp.getException());
        }
        boolean cont = false;
        switch (resp.getErrorCode()) {
        case NtStatus.NT_STATUS_SUCCESS:
        case NtStatus.NT_STATUS_NO_MORE_FILES:
            cont = true;
            break;
        case NtStatus.NT_STATUS_PENDING:
            // must be the last
            cont = false;
            break;
        case NtStatus.NT_STATUS_ACCESS_DENIED:
        case NtStatus.NT_STATUS_WRONG_PASSWORD:
        case NtStatus.NT_STATUS_LOGON_FAILURE:
        case NtStatus.NT_STATUS_ACCOUNT_RESTRICTION:
        case NtStatus.NT_STATUS_INVALID_LOGON_HOURS:
        case NtStatus.NT_STATUS_INVALID_WORKSTATION:
        case NtStatus.NT_STATUS_PASSWORD_EXPIRED:
        case NtStatus.NT_STATUS_ACCOUNT_DISABLED:
        case NtStatus.NT_STATUS_ACCOUNT_LOCKED_OUT:
        case NtStatus.NT_STATUS_TRUSTED_DOMAIN_FAILURE:
            throw new SmbAuthException(resp.getErrorCode());
        case NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED:
            break; /* normal for SPNEGO */
        case 0x10B: // NT_STATUS_NOTIFY_CLEANUP:
        case NtStatus.NT_STATUS_NOTIFY_ENUM_DIR:
            break;
        case 0xC00000BB: // NT_STATUS_NOT_SUPPORTED
        case 0xC0000010: // NT_STATUS_INVALID_DEVICE_REQUEST
            throw new SmbUnsupportedOperationException();
        case NtStatus.NT_STATUS_PATH_NOT_COVERED:
            if (!(req instanceof RequestWithPath)) {
                throw new SmbException("Invalid request for a DFS NT_STATUS_PATH_NOT_COVERED response " + req.getClass().getName());
            }
            final String path = ((RequestWithPath) req).getFullUNCPath();
            checkReferral(resp, path, (RequestWithPath) req);
            // checkReferral always throws and exception but put break here for clarity
            break;
        case NtStatus.NT_STATUS_STOPPED_ON_SYMLINK:
            throw createSymlinkException(req, resp);
        case NtStatus.NT_STATUS_BUFFER_OVERFLOW:
            if (resp instanceof Smb2ReadResponse) {
                break;
            }
            if (resp instanceof Smb2IoctlResponse) {
                final int ctlCode = ((Smb2IoctlResponse) resp).getCtlCode();
                if (ctlCode == Smb2IoctlRequest.FSCTL_PIPE_TRANSCEIVE || ctlCode == Smb2IoctlRequest.FSCTL_PIPE_PEEK) {
                    break;
                }
            }
            // fall through
        default:
            if (log.isDebugEnabled()) {
                log.debug("Error code: 0x" + Hexdump.toHexString(resp.getErrorCode(), 8) + " for " + req.getClass().getSimpleName());
            }
            throw new SmbException(resp.getErrorCode(), null);
        }
        return cont;
    }

    /**
     * Builds the exception for a STATUS_STOPPED_ON_SYMLINK response, carrying the link target the
     * server disclosed. Falls back to a plain {@link SmbException} if that data cannot be decoded,
     * so a malformed response never turns into something worse than the status itself.
     *
     * @param req the request that hit the link
     * @param resp its response
     * @return the exception to throw
     */
    private static SmbException createSymlinkException(final ServerMessageBlock2 req, final Response resp) {
        if (resp instanceof ServerMessageBlock2) {
            final ServerMessageBlock2 r = (ServerMessageBlock2) resp;
            try {
                final Smb2SymlinkErrorResponse symlink = Smb2SymlinkErrorResponse.decode(r.getErrorData(), r.getErrorContextCount());
                final String path = req instanceof RequestWithPath ? ((RequestWithPath) req).getFullUNCPath() : null;
                return new SmbSymlinkException(path, symlink);
            } catch (final SMBProtocolDecodingException e) {
                log.warn("Could not decode the symlink error data, reporting the status alone", e);
            }
        }
        return new SmbException(NtStatus.NT_STATUS_STOPPED_ON_SYMLINK, null);
    }

    /**
     * @param resp
     * @param path
     * @param req
     * @throws SmbException
     * @throws DfsReferral
     */
    private void checkReferral(final Response resp, final String path, final RequestWithPath req) throws SmbException, DfsReferral {
        DfsReferralData dr = null;
        if (!getContext().getConfig().isDfsDisabled()) {
            try {
                dr = getDfsReferrals(getContext(), path, req.getServer(), req.getDomain(), 0);
            } catch (final CIFSException e) {
                throw new SmbException("Failed to get DFS referral", e);
            }
        }
        if (dr == null) {
            if (log.isDebugEnabled()) {
                log.debug("Error code: 0x" + Hexdump.toHexString(resp.getErrorCode(), 8));
            }
            throw new SmbException(resp.getErrorCode(), null);
        }

        if (req.getDomain() != null && getContext().getConfig().isDfsConvertToFQDN() && dr instanceof DfsReferralDataImpl) {
            ((DfsReferralDataImpl) dr).fixupDomain(req.getDomain());
        }
        if (log.isDebugEnabled()) {
            log.debug("Got referral " + dr);
        }

        getContext().getDfs().cache(getContext(), path, dr);
        throw new DfsReferral(dr);
    }

    <T extends CommonServerMessageBlockResponse> T send(final CommonServerMessageBlockRequest request, final T response)
            throws SmbException {
        return send(request, response, Collections.<RequestParam> emptySet());
    }

    /**
     * Whether the SMB1 reply to a request signed with the given key is held to its signature. It is where this client
     * enforces signing by configuration, and where it asks for extended security and either the server requires signing,
     * or signing is forced for the connection, as for IPC$, and the server offers it. A server that offers none signs
     * nothing, with signing merely available neither does one, and Samba signs nothing for a session set up without
     * extended security, even where it requires signing. The reply to the extended security session setup that first
     * brings the key to the connection is the first one a server signs with it, and is held to it alike.
     */
    private boolean isSmb1ReplySigned(final SMBSigningDigest requestDigest) throws SmbException {
        return requestDigest != null && requestDigest == this.digest && isSmb1SigningHeld();
    }

    /*
     * Whether the request is the extended security session setup that brings the first key to the connection.
     */
    private boolean bringsSmb1Key(final CommonServerMessageBlockRequest request) {
        return this.digest == null && request.getDigest() != null && request instanceof final SmbComSessionSetupAndX setup
                && setup.carriesSecurityBlob();
    }

    /**
     * Whether SMB1 replies on this connection are held to their signatures once there is a key.
     */
    boolean isSmb1SigningHeld() throws SmbException {
        if (getContext().getConfig().isSigningEnforced()) {
            return true;
        }
        // not by the capabilities: they are in an unauthenticated reply, while what is asked for is this client's doing
        if ((getContext().getConfig().getFlags2() & SmbConstants.FLAGS2_EXTENDED_SECURITY_NEGOTIATION) == 0) {
            return false;
        }
        final SmbNegotiationResponse nego = getNegotiateResponse();
        return nego.isSigningRequired() || this.signingEnforced && nego.isSigningEnabled();
    }

    <T extends CommonServerMessageBlockResponse> T send(final CommonServerMessageBlockRequest request, T response,
            final Set<RequestParam> params) throws SmbException {
        ensureConnected(); /* must negotiate before we can test flags2, useUnicode, etc */
        if (this.smb2 && !(request instanceof ServerMessageBlock2)) {
            throw new SmbException("Not an SMB2 request " + request.getClass().getName());
        }
        if (!this.smb2 && !(request instanceof ServerMessageBlock)) {
            throw new SmbException("Not an SMB1 request");
        }

        this.negotiated.setupRequest(request);

        if (response != null) {
            request.setResponse(response); /* needed by sign */
            response.setDigest(this.smb2 || isSmb1ReplySigned(request.getDigest()) || bringsSmb1Key(request) && isSmb1SigningHeld()
                    ? request.getDigest()
                    : null);
        }

        try {
            if (log.isTraceEnabled()) {
                log.trace("Sending " + request);
            }
            if (request.isCancel()) {
                doSend0(request);
                return null;
            }
            if (request instanceof SmbComTransaction) {
                response = sendComTransaction(request, response, params);
            } else {
                if (response != null) {
                    response.setCommand(request.getCommand());
                }
                response = sendrecv(request, response, params);
            }
        } catch (final SmbException se) {
            throw se;
        } catch (final IOException ioe) {
            checkSignaturesVerified(request, ioe);
            throw new SmbException(ioe.getMessage(), ioe);
        }

        if (log.isTraceEnabled()) {
            log.trace("Response is " + response);
        }

        checkStatus(request, response);
        return response;
    }

    /**
     * Reports a reply whose signature did not verify as that, not as the transport failure it also caused. A
     * transport failure makes the tree send the request again, and the server may already have carried it out.
     */
    private static void checkSignaturesVerified(final CommonServerMessageBlockRequest request, final IOException failure)
            throws SMBSignatureValidationException {
        if (isAnyVerifyFailed(request)) {
            // The cause must not be the TransportException, which is what marks a failure as worth retrying
            final Throwable cause = failure.getCause() != null ? failure.getCause() : failure;
            throw new SMBSignatureValidationException("Signature verification failed for a reply from the server", cause);
        }
    }

    private static boolean isAnyVerifyFailed(final CommonServerMessageBlockRequest request) {
        for (CommonServerMessageBlockResponse cur = request.getResponse(); cur != null; cur = cur.getNextResponse()) {
            if (cur.isVerifyFailed()) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param request
     * @param response
     * @throws SmbException
     */
    private <T extends CommonServerMessageBlockResponse> boolean checkStatus(final CommonServerMessageBlockRequest request,
            final T response) throws SmbException {
        // A failure marks the whole chain, so the response that did not verify need not be the first to look failed
        if (this.smb2 && isAnyVerifyFailed(request)) {
            throw new SMBSignatureValidationException("Signature verification failed for a reply from the server");
        }
        CommonServerMessageBlockRequest cur = request;
        while (cur != null) {
            if (this.smb2) {
                if (!checkStatus2((ServerMessageBlock2) cur, cur.getResponse())) {
                    return false;
                }
            } else if (!checkStatus((ServerMessageBlock) cur, (ServerMessageBlock) cur.getResponse())) {
                return false;
            }
            cur = cur.getNext();
        }
        return true;
    }

    /**
     * @param request
     * @param response
     * @param params
     * @throws IOException
     * @throws SmbException
     * @throws TransportException
     * @throws EOFException
     */
    private <T extends CommonServerMessageBlock & Response> T sendComTransaction(final CommonServerMessageBlockRequest request,
            final T response, final Set<RequestParam> params) throws IOException, SmbException, TransportException, EOFException {
        response.setCommand(request.getCommand());
        final SmbComTransaction req = (SmbComTransaction) request;
        final SmbComTransactionResponse resp = (SmbComTransactionResponse) response;
        resp.reset();

        long k;

        /*
         * First request w/ interim response
         */
        try {
            req.setBuffer(getContext().getBufferCache().getBuffer());
            req.nextElement();
            if (req.hasMoreElements()) {
                final SmbComBlankResponse interim = new SmbComBlankResponse(getContext().getConfig());
                super.sendrecv(req, interim, params);
                if (interim.getErrorCode() != 0) {
                    checkStatus(req, interim);
                }
                k = req.nextElement().getMid();
            } else {
                k = makeKey(req);
            }

            try {
                resp.clearReceived();
                long timeout = getResponseTimeout(req);
                if (!params.contains(RequestParam.NO_TIMEOUT)) {
                    resp.setExpiration(System.currentTimeMillis() + timeout);
                } else {
                    resp.setExpiration(null);
                }

                final byte[] txbuf = getContext().getBufferCache().getBuffer();
                resp.setBuffer(txbuf);

                this.response_map.put(k, resp);
                failIfLost(resp);

                /*
                 * Send multiple fragments
                 */

                do {
                    doSend0(req);
                } while (req.hasMoreElements() && req.nextElement() != null);

                /*
                 * Receive multiple fragments
                 */
                boolean failed = false;
                synchronized (resp) {
                    while (!resp.isReceived() || resp.hasMoreElements()) {
                        // the receiver has given up on this response, so nothing is left to wait for
                        if (resp.isError() || resp.getException() != null) {
                            failed = true;
                            break;
                        }
                        if (!params.contains(RequestParam.NO_TIMEOUT)) {
                            resp.wait(timeout);
                            timeout = resp.getExpiration() - System.currentTimeMillis();
                            if (timeout <= 0) {
                                throw new TransportException(this + " timedout waiting for response to " + req);
                            }
                        } else {
                            resp.wait();
                            if (log.isTraceEnabled()) {
                                log.trace("Wait returned " + isDisconnected());
                            }
                            if (isDisconnected() && !isComplete(resp)) {
                                throw new EOFException("Transport closed while waiting for result");
                            }
                        }
                    }
                }

                if (failed) {
                    // The receiver says so before it has closed the connection, and a retry must not go out on that
                    // one. Not while holding the response's monitor, which the receiver takes under the transport's.
                    final TransportException failure =
                            new TransportException(this + " error reading response to " + req, resp.getException());
                    try {
                        disconnect(true);
                    } catch (final IOException ioe) {
                        failure.addSuppressed(ioe);
                    }
                    throw failure;
                }

                if (!resp.isReceived()) {
                    throw new TransportException("Failed to read response");
                }

                if (resp.getErrorCode() != 0) {
                    checkStatus(req, resp);
                }
                return response;
            } finally {
                this.response_map.remove(k);
                // The receiver looks a response up before it has read all of it, so one that was given up on may still
                // be written to. Its buffer only goes back to the cache once every fragment has arrived.
                if (resp.isReceived() && !resp.hasMoreElements()) {
                    getContext().getBufferCache().releaseBuffer(resp.releaseBuffer());
                } else {
                    resp.abandon();
                }
            }
        } catch (final InterruptedException ie) {
            throw new TransportException(ie);
        } finally {
            getContext().getBufferCache().releaseBuffer(req.releaseBuffer());
        }

    }

    @Override
    public String toString() {
        return super.toString() + "[" + this.address + ":" + this.port + ",state=" + this.state + ",signingEnforced=" + this.signingEnforced
                + ",usage=" + this.getUsageCount() + "]";
    }

    /* DFS */
    @Override
    public DfsReferralData getDfsReferrals(final CIFSContext ctx, final String path, final String targetHost, final String targetDomain,
            int rn) throws CIFSException {
        if (log.isDebugEnabled()) {
            log.debug("Resolving DFS path " + path);
        }

        if (path.length() >= 2 && path.charAt(0) == '\\' && path.charAt(1) == '\\') {
            throw new SmbException("Path must not start with double slash: " + path);
        }

        try (SmbSessionImpl sess = getSmbSession(ctx, targetHost, targetDomain);
                SmbTransportImpl transport = sess.getTransport();
                SmbTreeImpl ipc = sess.getSmbTree("IPC$", null)) {

            final DfsReferralRequestBuffer dfsReq = new DfsReferralRequestBuffer(path, 3);
            DfsReferralResponseBuffer dfsResp;
            if (isSMB2()) {
                final Smb2IoctlRequest req = new Smb2IoctlRequest(ctx.getConfig(), Smb2IoctlRequest.FSCTL_DFS_GET_REFERRALS);
                req.setFlags(Smb2IoctlRequest.SMB2_O_IOCTL_IS_FSCTL);
                req.setInputData(dfsReq);
                dfsResp = ipc.send(req).getOutputData(DfsReferralResponseBuffer.class);
            } else {
                final Trans2GetDfsReferralResponse resp = new Trans2GetDfsReferralResponse(ctx.getConfig());
                ipc.send(new Trans2GetDfsReferral(ctx.getConfig(), path), resp);
                dfsResp = resp.getDfsResponse();
            }

            if (dfsResp.getNumReferrals() == 0) {
                return null;
            }
            if (rn == 0 || dfsResp.getNumReferrals() < rn) {
                rn = dfsResp.getNumReferrals();
            }

            DfsReferralDataImpl cur = null;
            final long expiration = System.currentTimeMillis() + ctx.getConfig().getDfsTtl() * 1000;
            final Referral[] refs = dfsResp.getReferrals();
            for (int di = 0; di < rn; di++) {
                final DfsReferralDataImpl dr = DfsReferralDataImpl.fromReferral(refs[di], path, expiration, dfsResp.getPathConsumed());
                dr.setDomain(targetDomain);

                if ((dfsResp.getTflags() & 0x2) == 0 && (dr.getFlags() & 0x2) == 0) {
                    log.debug("Non-root referral is not final " + dfsResp);
                    dr.intermediate();
                }

                if ((cur != null)) {
                    cur.append(dr);
                }
                cur = dr;
            }

            if (log.isDebugEnabled()) {
                log.debug("Got referral " + cur);
            }
            return cur;
        }
    }

    byte[] getPreauthIntegrityHash() {
        return this.preauthIntegrityHash;
    }

    private void updatePreauthHash(final byte[] input) throws CIFSException {
        synchronized (this.preauthLock) {
            this.preauthIntegrityHash = calculatePreauthHash(input, 0, input.length, this.preauthIntegrityHash);
        }
    }

    byte[] calculatePreauthHash(final byte[] input, final int off, final int len, final byte[] oldHash) throws CIFSException {
        if (!this.smb2 || this.negotiated == null) {
            throw new SmbUnsupportedOperationException();
        }

        final Smb2NegotiateResponse resp = (Smb2NegotiateResponse) this.negotiated;
        if (!resp.getSelectedDialect().atLeast(DialectVersion.SMB311)) {
            throw new SmbUnsupportedOperationException();
        }

        MessageDigest dgst = switch (resp.getSelectedPreauthHash()) {
        case 1 -> Crypto.getSHA512();
        default -> throw new SmbUnsupportedOperationException();
        };
        if (oldHash != null) {
            dgst.update(oldHash);
        }
        dgst.update(input, off, len);
        return dgst.digest();
    }

    /**
     * Create encryption context for SMB3 encrypted communication
     *
     * @param sessionKey the session key from GSS-API authentication
     * @param preauthHash the pre-authentication integrity hash (SMB 3.1.1 only)
     * @return encryption context
     * @throws CIFSException if encryption is not supported or fails
     */
    Smb2EncryptionContext createEncryptionContext(final byte[] sessionKey, final byte[] preauthHash) throws CIFSException {
        if (!this.smb2 || this.negotiated == null) {
            throw new SmbUnsupportedOperationException("SMB2/SMB3 required for encryption");
        }

        final Smb2NegotiateResponse resp = (Smb2NegotiateResponse) this.negotiated;
        final DialectVersion dialect = resp.getSelectedDialect();
        int cipherId = -1;

        if (dialect.atLeast(DialectVersion.SMB311)) {
            cipherId = resp.getSelectedCipher();
            if (cipherId == -1) {
                // MS-SMB2 3.2.5.2: with no encryption capabilities context in the response the cipher is
                // AES-128-CCM.
                cipherId = EncryptionNegotiateContext.CIPHER_AES128_CCM;
            }
        } else if (dialect.atLeast(DialectVersion.SMB300)) {
            // SMB 3.0/3.0.2 only supports AES-128-CCM
            cipherId = EncryptionNegotiateContext.CIPHER_AES128_CCM;
        } else {
            throw new SmbUnsupportedOperationException("SMB3 required for encryption, negotiated: " + dialect);
        }

        try {
            // Derive encryption and decryption keys using SMB3 KDF, at the length the negotiated cipher requires:
            // the AES-256 ciphers need 32 bytes. Only the cipher keys vary - the signing key stays 16 bytes
            // whatever was negotiated, which is why the length is passed here and not inside the derivation.
            final int dialectInt = dialect.getDialect();
            final int keyLength = Smb2EncryptionContext.keyLength(cipherId);
            final byte[] encryptionKey = Smb3KeyDerivation.deriveEncryptionKey(dialectInt, sessionKey, preauthHash, keyLength);
            final byte[] decryptionKey = Smb3KeyDerivation.deriveDecryptionKey(dialectInt, sessionKey, preauthHash, keyLength);

            return new Smb2EncryptionContext(cipherId, dialect, encryptionKey, decryptionKey);
        } catch (final Exception e) {
            throw new CIFSException("Failed to create encryption context", e);
        }
    }

    /**
     * Registers a session under its server-assigned id so inbound encrypted messages can be routed to its keys.
     *
     * @param sessionId
     *            the server-assigned session id
     * @param session
     *            the session
     */
    void registerSessionId(final long sessionId, final SmbSessionImpl session) {
        if (sessionId != 0) {
            this.sessionsById.put(sessionId, session);
        }
    }

    /**
     * Removes a session from the id index.
     *
     * @param sessionId
     *            the server-assigned session id
     */
    void unregisterSessionId(final long sessionId) {
        if (sessionId != 0) {
            this.sessionsById.remove(sessionId);
        }
    }

    /**
     * @param sessionId
     *            the server-assigned session id
     * @return the session with that id, or null if no such session is established
     */
    SmbSessionImpl getSessionById(final long sessionId) {
        return this.sessionsById.get(sessionId);
    }

    public int getRequestSecurityMode(final Smb2NegotiateResponse first) {
        int securityMode = Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED;
        if (this.signingEnforced || first != null && first.isSigningRequired()) {
            securityMode = Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED | Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED;
        }

        return securityMode;
    }
}
