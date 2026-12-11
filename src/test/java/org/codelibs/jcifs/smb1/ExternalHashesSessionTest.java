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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;

/**
 * Externally supplied password hashes cannot be used when the server asks for extended security.
 */
class ExternalHashesSessionTest {

    @Test
    void refusedBeforeAnythingIsSent() throws Exception {
        final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", "alice", new byte[8], new byte[24], new byte[24]);
        final SmbSession session = new SmbSession(null, 0, null, 0, auth);
        session.transport = mock(SmbTransport.class);
        when(session.transport.hasCapability(SmbConstants.CAP_EXTENDED_SECURITY)).thenReturn(true);

        assertThrows(SmbAuthException.class, () -> session.sessionSetup(null, null));

        verify(session.transport, never()).send(any(), any());
        verify(session.transport, never()).disconnect(anyBoolean());
        assertEquals(0, session.connectionState);
    }
}
