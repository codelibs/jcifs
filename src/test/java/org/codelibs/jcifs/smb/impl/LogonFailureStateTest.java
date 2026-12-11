/*
 * © 2026 CodeLibs, Inc.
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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.List;
import java.util.Properties;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.internal.smb2.nego.Smb2NegotiateResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * What stays behind after a logon fails.
 */
class LogonFailureStateTest {

    @Test
    void uncheckedFailureDoesNotLeaveTheTreeConnecting() throws Exception {
        final SmbSessionImpl session = mock(SmbSessionImpl.class);
        final SmbTransportImpl transport = mock(SmbTransportImpl.class);
        final CIFSContext context = mock(CIFSContext.class);
        final Configuration config = mock(Configuration.class);
        when(session.getConfig()).thenReturn(config);
        when(session.getContext()).thenReturn(context);
        when(context.getConfig()).thenReturn(config);
        when(session.getTransport()).thenReturn(transport);
        when(session.acquire()).thenReturn(session);
        when(session.isConnected()).thenReturn(true);
        when(session.getTargetHost()).thenReturn("localhost");
        when(transport.isSMB2()).thenReturn(true);
        when(transport.getContext()).thenReturn(context);
        when(transport.getNegotiateResponse()).thenReturn(mock(Smb2NegotiateResponse.class));
        when(session.send(any(), any())).thenThrow(new IllegalStateException("unchecked"));
        final SmbTreeImpl tree = new SmbTreeImpl(session, "SHARE", "A:");

        // a tree left in the connecting state makes the second attempt wait for ever
        assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            assertThrows(IllegalStateException.class, () -> tree.treeConnect(null, null));
            assertThrows(IllegalStateException.class, () -> tree.treeConnect(null, null));
        });
    }

    @ParameterizedTest
    @CsvSource({ "true, false, true", "true, true, false", "false, false, false" })
    void onlySessionsThatWereNeverEstablishedAreDiscarded(final boolean fails, final boolean connected, final boolean discarded)
            throws Exception {
        final CIFSContext context = mock(CIFSContext.class);
        final Configuration config = new PropertyConfiguration(new Properties());
        when(context.getConfig()).thenReturn(config);
        final SmbTransportPoolImpl pool = spy(new SmbTransportPoolImpl());
        when(context.getTransportPool()).thenReturn(pool);
        final Address address = mock(Address.class);
        final SmbTransportImpl transport = mock(SmbTransportImpl.class);
        final SmbSessionImpl session = mock(SmbSessionImpl.class);
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        doReturn(transport).when(pool).getSmbTransport(any(), any(Address.class), anyInt(), anyBoolean(), anyBoolean());
        when(transport.unwrap(any())).thenReturn(transport);
        when(transport.getSmbSession(any(), any(), any())).thenReturn(session);
        when(session.unwrap(any())).thenReturn(session);
        when(session.getSmbTree(any(), any())).thenReturn(tree);
        when(tree.unwrap(any())).thenReturn(tree);
        when(session.isConnected()).thenReturn(connected);
        if (fails) {
            doThrow(new SmbAuthException("rejected")).when(tree).connectLogon(context);
            assertThrows(SmbAuthException.class, () -> pool.logon(context, address));
        } else {
            pool.logon(context, address);
        }

        verify(session).close();
        verify(transport, discarded ? org.mockito.Mockito.times(1) : never()).discardSession(session);
    }

    @ParameterizedTest
    @CsvSource({ "false, true", "true, true", "true, false" })
    void sessionOfAnHttpClientIsLoggedOffWhateverTheOutcome(final boolean fails, final boolean connected) throws Exception {
        final CIFSContext context = mock(CIFSContext.class);
        final Configuration config = new PropertyConfiguration(new Properties());
        when(context.getConfig()).thenReturn(config);
        // the responses an HTTP client computed against another challenge
        when(context.getCredentials())
                .thenReturn(new NtlmPasswordAuthentication("DOMAIN", "alice", new byte[8], new byte[24], new byte[24]));
        final SmbTransportPoolImpl pool = spy(new SmbTransportPoolImpl());
        when(context.getTransportPool()).thenReturn(pool);
        final Address address = mock(Address.class);
        final SmbTransportImpl transport = mock(SmbTransportImpl.class);
        final SmbSessionImpl session = mock(SmbSessionImpl.class);
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        doReturn(transport).when(pool).getSmbTransport(any(), any(Address.class), anyInt(), anyBoolean(), anyBoolean());
        when(transport.unwrap(any())).thenReturn(transport);
        when(transport.getSmbSession(any(), any(), any())).thenReturn(session);
        when(session.unwrap(any())).thenReturn(session);
        when(session.getSmbTree(any(), any())).thenReturn(tree);
        when(tree.unwrap(any())).thenReturn(tree);
        when(session.isConnected()).thenReturn(connected);
        if (fails) {
            doThrow(new SmbAuthException("rejected")).when(tree).connectLogon(context);
            assertThrows(SmbAuthException.class, () -> pool.logon(context, address));
        } else {
            pool.logon(context, address);
        }

        verify(session).logoff(false, false);
        verify(transport).discardSession(session);
    }

    @Test
    void sessionOfOrdinaryCredentialsIsKeptForReuse() throws Exception {
        final CIFSContext context = mock(CIFSContext.class);
        final Configuration config = new PropertyConfiguration(new Properties());
        when(context.getConfig()).thenReturn(config);
        when(context.getCredentials()).thenReturn(new NtlmPasswordAuthenticator("DOMAIN", "alice", "secret"));
        final SmbTransportPoolImpl pool = spy(new SmbTransportPoolImpl());
        when(context.getTransportPool()).thenReturn(pool);
        final SmbTransportImpl transport = mock(SmbTransportImpl.class);
        final SmbSessionImpl session = mock(SmbSessionImpl.class);
        final SmbTreeImpl tree = mock(SmbTreeImpl.class);
        doReturn(transport).when(pool).getSmbTransport(any(), any(Address.class), anyInt(), anyBoolean(), anyBoolean());
        when(transport.unwrap(any())).thenReturn(transport);
        when(transport.getSmbSession(any(), any(), any())).thenReturn(session);
        when(session.unwrap(any())).thenReturn(session);
        when(session.getSmbTree(any(), any())).thenReturn(tree);
        when(tree.unwrap(any())).thenReturn(tree);
        when(session.isConnected()).thenReturn(true);

        pool.logon(context, mock(Address.class));

        verify(session, never()).logoff(anyBoolean(), anyBoolean());
        verify(transport, never()).discardSession(session);
    }

    @Test
    void discardKeepsSessionsThatAreInUse() throws Exception {
        final CIFSContext context = new BaseContext(new PropertyConfiguration(new Properties()));
        final SmbTransportImpl transport = new SmbTransportImpl(context, mock(Address.class), 445, null, 0, false);
        final SmbSessionImpl idle = mock(SmbSessionImpl.class);
        final SmbSessionImpl busy = mock(SmbSessionImpl.class);
        when(busy.isInUse()).thenReturn(true);
        final Field field = SmbTransportImpl.class.getDeclaredField("sessions");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        final List<SmbSessionImpl> sessions = (List<SmbSessionImpl>) field.get(transport);
        sessions.add(idle);
        sessions.add(busy);

        transport.discardSession(idle);
        transport.discardSession(busy);

        assertFalse(sessions.contains(idle));
        assertTrue(sessions.contains(busy));
    }
}
