/*
 * © 2016 AgNO3 Gmbh & Co. KG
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
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.SmbTransport;
import org.codelibs.jcifs.smb.SmbTransportPool;
import org.codelibs.jcifs.smb.util.transport.TransportException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Implementation of the SMB transport pool for managing SMB connections.
 * Provides connection pooling and reuse for improved performance.
 *
 * @author mbechler
 *
 * <p>This class is intended for internal use.</p>
 */
public class SmbTransportPoolImpl implements SmbTransportPool {

    /**
     * Constructs a new SmbTransportPoolImpl instance.
     * This transport pool manages SMB connections for the client.
     */
    public SmbTransportPoolImpl() {
    }

    private static final Logger log = LoggerFactory.getLogger(SmbTransportPoolImpl.class);

    private final List<SmbTransportImpl> connections = new LinkedList<>();
    private final List<SmbTransportImpl> nonPooledConnections = new LinkedList<>();
    private final ConcurrentLinkedQueue<SmbTransportImpl> toRemove = new ConcurrentLinkedQueue<>();
    final Map<String, Integer> failCounts = new ConcurrentHashMap<>();

    @Override
    public SmbTransportImpl getSmbTransport(final CIFSContext tc, final Address address, final int port, final boolean nonPooled) {
        return getSmbTransport(tc, address, port, tc.getConfig().getLocalAddr(), tc.getConfig().getLocalPort(), null, nonPooled);
    }

    @Override
    public SmbTransportImpl getSmbTransport(final CIFSContext tc, final Address address, final int port, final boolean nonPooled,
            final boolean forceSigning) {
        return getSmbTransport(tc, address, port, tc.getConfig().getLocalAddr(), tc.getConfig().getLocalPort(), null, nonPooled,
                forceSigning);
    }

    @Override
    public SmbTransportImpl getSmbTransport(final CIFSContext tc, final Address address, final int port, final InetAddress localAddr,
            final int localPort, final String hostName, final boolean nonPooled) {
        return getSmbTransport(tc, address, port, localAddr, localPort, hostName, nonPooled, false);
    }

    @Override
    public SmbTransportImpl getSmbTransport(final CIFSContext tc, final Address address, int port, final InetAddress localAddr,
            final int localPort, final String hostName, final boolean nonPooled, final boolean forceSigning) {
        if (port <= 0) {
            port = SmbConstants.DEFAULT_PORT;
        }
        synchronized (this.connections) {
            cleanup();
            if (log.isTraceEnabled()) {
                log.trace("Exclusive " + nonPooled + " enforced signing " + forceSigning);
            }
            if (!nonPooled && tc.getConfig().getSessionLimit() != 1) {
                final SmbTransportImpl existing = findConnection(tc, address, port, localAddr, localPort, hostName, forceSigning, false);
                if (existing != null) {
                    return existing;
                }
            }
            final SmbTransportImpl conn = new SmbTransportImpl(tc, address, port, localAddr, localPort, forceSigning);
            if (log.isDebugEnabled()) {
                log.debug("New transport connection " + conn);
            }
            if (nonPooled) {
                this.nonPooledConnections.add(conn);
            } else {
                this.connections.add(0, conn);
            }
            return conn;
        }
    }

    /**
     * @param tc
     * @param address
     * @param port
     * @param localAddr
     * @param localPort
     * @param hostName
     * @param forceSigning
     * @return
     */
    private SmbTransportImpl findConnection(final CIFSContext tc, final Address address, final int port, final InetAddress localAddr,
            final int localPort, final String hostName, final boolean forceSigning, final boolean connectedOnly) {
        for (final SmbTransportImpl conn : this.connections) {
            if (conn.matches(address, port, localAddr, localPort, hostName)
                    && (tc.getConfig().getSessionLimit() == 0 || conn.getNumSessions() < tc.getConfig().getSessionLimit())) {
                try {
                    if (conn.isConnectionPending()) {
                        // A transport that is still to be connected has nothing negotiated for the checks below, and
                        // skipping it made every caller that arrived while the first one was connecting open a
                        // connection of its own - one per thread, all from the same client, which Windows resets
                        // under load. Share it with a caller that would have created it the same way; that caller
                        // waits for the connect in ensureConnected rather than making another.
                        if (connectedOnly || !conn.wasCreatedFor(tc, forceSigning)) {
                            continue;
                        }
                        if (log.isTraceEnabled()) {
                            log.trace("Sharing transport connection that is still being connected " + conn);
                        }
                        return conn.acquire();
                    }

                    if (conn.isFailed() || connectedOnly && conn.isDisconnected()) {
                        continue;
                    }

                    if (forceSigning && !conn.isSigningEnforced()) {
                        // if signing is enforced and was not on the connection, skip
                        if (log.isTraceEnabled()) {
                            log.debug("Cannot reuse, signing enforced but connection does not have it enabled " + conn);
                        }
                        continue;
                    }

                    if (!forceSigning && !tc.getConfig().isSigningEnforced() && conn.isSigningEnforced()
                            && !conn.getNegotiateResponse().isSigningRequired()) {
                        // if signing is not enforced, dont use connections that have signing enforced
                        // for purposes that dont require it.
                        if (log.isTraceEnabled()) {
                            log.debug("Cannot reuse, signing enforced on connection " + conn);
                        }
                        continue;
                    }

                    if (!conn.getNegotiateResponse().canReuse(tc, forceSigning)) {
                        if (log.isTraceEnabled()) {
                            log.trace("Cannot reuse, different config " + conn);
                        }
                        continue;
                    }
                } catch (final CIFSException e) {
                    log.debug("Error while checking for reuse", e);
                    continue;
                }

                if (log.isTraceEnabled()) {
                    log.trace("Reusing transport connection " + conn);
                }
                return conn.acquire();
            }
        }

        return null;
    }

    @Override
    public SmbTransportImpl getSmbTransport(final CIFSContext tf, final String name, final int port, final boolean exclusive,
            final boolean forceSigning) throws IOException {

        final Address[] addrs = tf.getNameServiceClient().getAllByName(name, true);

        if (addrs == null || addrs.length == 0) {
            throw new UnknownHostException(name);
        }

        Arrays.sort(addrs, (o1, o2) -> {
            Integer fail1 = SmbTransportPoolImpl.this.failCounts.get(o1.getHostAddress());
            Integer fail2 = SmbTransportPoolImpl.this.failCounts.get(o2.getHostAddress());
            if (fail1 == null) {
                fail1 = 0;
            }
            if (fail2 == null) {
                fail2 = 0;
            }
            return Integer.compare(fail1, fail2);
        });

        synchronized (this.connections) {
            for (final Address addr : addrs) {
                final SmbTransportImpl found = findConnection(tf, addr, port, tf.getConfig().getLocalAddr(), tf.getConfig().getLocalPort(),
                        name, forceSigning, true);
                if (found != null) {
                    return found;
                }
            }
        }

        IOException ex = null;
        for (final Address addr : addrs) {
            if (log.isDebugEnabled()) {
                log.debug("Trying address {}", addr);
            }
            try (SmbTransportImpl trans = getSmbTransport(tf, addr, port, exclusive, forceSigning).unwrap(SmbTransportImpl.class)) {
                try {
                    trans.ensureConnected();
                } catch (final IOException e) {
                    removeTransport(trans);
                    throw e;
                }
                return trans.acquire();
            } catch (final IOException e) {
                final String hostAddress = addr.getHostAddress();
                final Integer failCount = this.failCounts.get(hostAddress);
                if (failCount == null) {
                    this.failCounts.put(hostAddress, 1);
                } else {
                    this.failCounts.put(hostAddress, failCount + 1);
                }
                ex = e;
            }
        }

        if (ex != null) {
            throw ex;
        }
        throw new TransportException("All connection attempts failed");
    }

    /**
     * Checks if the specified transport is contained in the connection pool
     * @param trans the transport to check for
     * @return whether (non-exclusive) connection is in the pool
     */
    public boolean contains(final SmbTransport trans) {
        synchronized (this.connections) {
            cleanup();
            return this.connections.contains(trans);
        }
    }

    @Override
    public void removeTransport(final SmbTransport trans) {
        if (log.isDebugEnabled()) {
            log.debug("Scheduling transport connection for removal " + trans + " (" + System.identityHashCode(trans) + ")");
        }
        this.toRemove.add((SmbTransportImpl) trans);
    }

    private void cleanup() {
        synchronized (this.connections) {
            SmbTransportImpl trans;
            while ((trans = this.toRemove.poll()) != null) {

                if (log.isDebugEnabled()) {
                    log.debug("Removing transport connection " + trans + " (" + System.identityHashCode(trans) + ")");
                }
                this.connections.remove(trans);
                this.nonPooledConnections.remove(trans);
            }
        }
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.SmbTransportPool#close()
     */
    @Override
    public boolean close() throws CIFSException {
        boolean inUse = false;

        List<SmbTransportImpl> toClose;
        synchronized (this.connections) {
            cleanup();
            log.debug("Closing pool");
            toClose = new LinkedList<>(this.connections);
            toClose.addAll(this.nonPooledConnections);
            this.connections.clear();
            this.nonPooledConnections.clear();
        }
        for (final SmbTransportImpl conn : toClose) {
            try {
                inUse |= conn.disconnect(false, false);
            } catch (final IOException e) {
                log.warn("Failed to close connection", e);
            }
        }
        synchronized (this.connections) {
            cleanup();
        }
        return inUse;
    }

    @Override
    public byte[] getChallenge(final CIFSContext tf, final Address dc) throws SmbException {
        return getChallenge(tf, dc, 0);
    }

    @Override
    public byte[] getChallenge(final CIFSContext tf, final Address dc, final int port) throws SmbException {
        try (SmbTransportInternal trans = tf.getTransportPool()
                .getSmbTransport(tf, dc, port, false, !tf.getCredentials().isAnonymous() && tf.getConfig().isIpcSigningEnforced())
                .unwrap(SmbTransportInternal.class)) {
            trans.ensureConnected();
            return trans.getServerEncryptionKey();
        } catch (final SmbException e) {
            throw e;
        } catch (final IOException e) {
            throw new SmbException("Connection failed", e);
        }
    }

    @Override
    public void logon(final CIFSContext tf, final Address dc) throws SmbException {
        logon(tf, dc, 0);
    }

    @Override
    @Deprecated
    public void logon(final CIFSContext tf, final Address dc, final int port) throws SmbException {
        try (SmbTransportInternal smbTransport = tf.getTransportPool()
                .getSmbTransport(tf, dc, port, false, tf.getConfig().isIpcSigningEnforced())
                .unwrap(SmbTransportInternal.class)) {
            final SmbSessionInternal session = smbTransport.getSmbSession(tf, dc.getHostName(), null).unwrap(SmbSessionInternal.class);
            boolean loggedOn = false;
            try {
                try (SmbSessionInternal smbSession = session;
                        SmbTreeInternal tree = smbSession.getSmbTree(tf.getConfig().getLogonShare(), null).unwrap(SmbTreeInternal.class)) {
                    tree.connectLogon(tf);
                    loggedOn = true;
                }
            } finally {
                if (smbTransport instanceof final SmbTransportImpl transport && session instanceof final SmbSessionImpl ssn) {
                    if (tf.getCredentials() instanceof final NtlmPasswordAuthenticator npa
                            && NtlmPasswordAuthenticator.hasExternalHashes(npa)) {
                        // the responses of an HTTP client belong to one exchange, so nothing reuses this session; it would
                        // stay on the server and on the pooled transport until the connection is closed
                        synchronized (transport) {
                            ssn.logoff(false, false);
                            transport.discardSession(ssn);
                        }
                    } else if (!loggedOn && !ssn.isConnected()) {
                        // rejected credentials would otherwise stay on the pooled transport until it is closed
                        transport.discardSession(ssn);
                    }
                }
            }
        }
    }

}
