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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;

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
}
