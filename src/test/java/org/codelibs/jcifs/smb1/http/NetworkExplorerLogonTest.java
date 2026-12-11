/* org.codelibs.jcifs.smb smb client library in Java
 * Copyright (C) 2008  "Michael B. Allen" <jcifs at samba dot org>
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

package org.codelibs.jcifs.smb1.http;

import org.junit.jupiter.api.AfterEach;
import org.codelibs.jcifs.smb1.Config;
import java.util.Properties;
import java.io.ByteArrayOutputStream;
import java.io.ByteArrayInputStream;
import java.util.List;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Base64;
import java.util.Collections;

import org.codelibs.jcifs.smb1.NtlmPasswordAuthentication;
import org.codelibs.jcifs.smb1.SmbAuthException;
import org.codelibs.jcifs.smb1.SmbSession;
import org.codelibs.jcifs.smb1.UniAddress;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;

import jakarta.servlet.ServletConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

/**
 * Without configured credentials the explorer serves content only after a successful logon.
 */
@SuppressWarnings("deprecation")
class NetworkExplorerLogonTest {

    private final NetworkExplorer explorer = new NetworkExplorer();
    private final HttpServletRequest request = mock(HttpServletRequest.class);
    private final HttpServletResponse response = mock(HttpServletResponse.class);
    private final HttpSession session = mock(HttpSession.class);

    private final Properties saved = new Properties();

    @BeforeEach
    void setUp() throws Exception {
        // the explorer changes the global legacy settings
        try (ByteArrayOutputStream settings = new ByteArrayOutputStream()) {
            Config.store(settings, "saved");
            this.saved.load(new ByteArrayInputStream(settings.toByteArray()));
        }
        final ServletConfig config = mock(ServletConfig.class);
        when(config.getInitParameterNames()).thenReturn(Collections.enumeration(List.of("jcifs.http.enableBasic")));
        when(config.getInitParameter("jcifs.http.enableBasic")).thenReturn("true");
        when(config.getServletContext()).thenReturn(mock(ServletContext.class));
        explorer.init(config);
        when(request.isSecure()).thenReturn(true);
        when(request.getSession()).thenReturn(session);
        when(request.getPathInfo()).thenReturn("/127.0.0.1/");
    }

    @AfterEach
    void tearDown() {
        Config.setProperties(this.saved);
    }

    private void basic(final String userPassword) {
        when(request.getHeader("Authorization")).thenReturn("Basic " + Base64.getEncoder().encodeToString(userPassword.getBytes()));
    }

    @Test
    void refusedLogonServesNothing() throws Exception {
        basic("alice:wrong");
        try (MockedStatic<SmbSession> smb = mockStatic(SmbSession.class)) {
            smb.when(() -> SmbSession.logon(any(UniAddress.class), any(NtlmPasswordAuthentication.class)))
                    .thenThrow(mock(SmbAuthException.class));

            explorer.doGet(request, response);
        }

        verify(response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        verify(response, never()).getWriter();
        verify(session, never()).setAttribute(any(), any());
    }

    @ParameterizedTest
    @ValueSource(strings = { ":", "guest:x" })
    void anonymousAndGuestAreRefusedWithoutLogon(final String userPassword) throws Exception {
        basic(userPassword);
        try (MockedStatic<SmbSession> smb = mockStatic(SmbSession.class)) {
            explorer.doGet(request, response);

            smb.verifyNoInteractions();
        }

        verify(response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        verify(session, never()).setAttribute(any(), any());
    }

    @Test
    void queryInThePathIsRefused() throws Exception {
        basic("alice:secret");
        when(request.getPathInfo()).thenReturn("/127.0.0.1/?server=elsewhere");

        explorer.doGet(request, response);

        verify(response).sendError(HttpServletResponse.SC_BAD_REQUEST);
        verify(session, never()).setAttribute(any(), any());
    }
}
