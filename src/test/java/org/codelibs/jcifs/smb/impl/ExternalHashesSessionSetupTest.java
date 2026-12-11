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

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Externally supplied password hashes cannot be used when the server asks for extended security.
 */
class ExternalHashesSessionSetupTest {

    @ParameterizedTest
    @CsvSource({ "true, false", "false, true" })
    void refusedBeforeAnythingIsSent(final boolean smb2, final boolean extendedSecurity) throws Exception {
        final CIFSContext context = new BaseContext(new PropertyConfiguration(new Properties()))
                .withCredentials(new NtlmPasswordAuthentication("", "alice", new byte[8], new byte[24], new byte[24]));
        final SmbTransportImpl transport = mock(SmbTransportImpl.class);
        when(transport.acquire()).thenReturn(transport);
        when(transport.unwrap(any())).thenReturn(transport);
        when(transport.isSMB2()).thenReturn(smb2);
        when(transport.hasCapability(SmbConstants.CAP_EXTENDED_SECURITY)).thenReturn(extendedSecurity);
        final SmbSessionImpl session = new SmbSessionImpl(context, "server", "", transport);

        final SmbAuthException e = assertThrows(SmbAuthException.class, () -> session.sessionSetup(null, null));

        assertTrue(e.getMessage().contains("extended security"), e.getMessage());
        verify(transport, never()).getNegotiateResponse();
        verify(transport, never()).disconnect(anyBoolean());
    }
}
