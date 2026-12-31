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
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.net.InetAddress;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import org.codelibs.jcifs.smb1.ntlmssp.NtlmFlags;
import org.codelibs.jcifs.smb1.ntlmssp.Type2Message;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * What stays behind after a logon fails.
 */
class LogonFailureStateTest {

    @Test
    void uncheckedFailureDoesNotLeaveTheSessionConnecting() throws Exception {
        final SmbSession session = new SmbSession(null, 0, null, 0, NtlmPasswordAuthentication.ANONYMOUS);
        session.transport = mock(SmbTransport.class);
        doThrow(new IllegalStateException("unchecked")).when(session.transport).connect();

        // a session left in the connecting state makes the second attempt wait for ever
        assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            assertThrows(IllegalStateException.class, () -> session.sessionSetup(null, null));
            assertThrows(IllegalStateException.class, () -> session.sessionSetup(null, null));
        });
        assertEquals(0, session.connectionState);
    }

    @Test
    void uncheckedFailureDoesNotLeaveTheTreeConnecting() throws Exception {
        final SmbSession session = mock(SmbSession.class);
        session.transport = mock(SmbTransport.class);
        session.transport.tconHostName = "localhost";
        when(session.transport()).thenReturn(session.transport);
        doThrow(new IllegalStateException("unchecked")).when(session).send(any(), any());
        final SmbTree tree = new SmbTree(session, "share", null);

        assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            assertThrows(IllegalStateException.class, () -> tree.treeConnect(null, null));
            assertThrows(IllegalStateException.class, () -> tree.treeConnect(null, null));
        });
        assertEquals(0, tree.connectionState);
    }

    @Test
    @DisplayName("a login is not completed by a reply that did not verify")
    void unverifiedReplyDoesNotCompleteALogin() throws Exception {
        final SmbSession session = new SmbSession(null, 0, null, 0, NtlmPasswordAuthentication.ANONYMOUS);
        session.transport = mock(SmbTransport.class);
        session.transport.server = session.transport.new ServerData();
        doAnswer(invocation -> {
            ((ServerMessageBlock) invocation.getArgument(1)).verifyFailed = true;
            return null;
        }).when(session.transport).send(any(), any());

        final SmbException e = assertThrows(SmbException.class, () -> session.sessionSetup(null, null));

        assertEquals("Signature verification failed.", e.getMessage());
        assertEquals(0, session.connectionState);
    }

    @Test
    @DisplayName("an NTLMSSP login is not completed by a reply that did not verify")
    void unverifiedReplyDoesNotCompleteAnNtlmsspLogin() throws Exception {
        final SmbSession session = new SmbSession(null, 0, null, 0, new NtlmPasswordAuthentication("", "alice", "secret"));
        session.transport = mock(SmbTransport.class);
        session.transport.server = session.transport.new ServerData();
        session.transport.server.security = SmbConstants.SECURITY_USER;
        when(session.transport.hasCapability(SmbConstants.CAP_EXTENDED_SECURITY)).thenReturn(true);
        final byte[] challenge = new Type2Message(NtlmFlags.NTLMSSP_NEGOTIATE_UNICODE | NtlmFlags.NTLMSSP_NEGOTIATE_NTLM2,
                new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, "SERVER").toByteArray();
        final AtomicInteger sent = new AtomicInteger();
        doAnswer(invocation -> {
            final SmbComSessionSetupAndXResponse response = invocation.getArgument(1);
            if (sent.incrementAndGet() == 1) {
                response.blob = challenge;
            } else {
                response.verifyFailed = true;
            }
            return null;
        }).when(session.transport).send(any(), any());

        final SmbException e = assertThrows(SmbException.class, () -> session.sessionSetup(null, null));

        assertEquals("Signature verification failed.", e.getMessage());
        assertEquals(2, sent.get());
        assertEquals(0, session.connectionState);
    }

    @Test
    void refusedLogonDoesNotLeaveASessionOnTheConnection() throws Exception {
        final UniAddress dc = new UniAddress(InetAddress.getByAddress("localhost", new byte[] { 127, 0, 0, 1 }));
        // nothing listens on this port, so every logon fails
        final int port = 1;
        final SmbTransport transport = SmbTransport.getSmbTransport(dc, port);

        assertThrows(SmbException.class,
                () -> SmbSession.logon(dc, port, new NtlmPasswordAuthentication("", "alice", new byte[8], new byte[24], new byte[24])));
        assertThrows(SmbException.class, () -> SmbSession.logon(dc, port, new NtlmPasswordAuthentication("", "bob", "secret")));

        assertTrue(transport.sessions.isEmpty());
    }
}
