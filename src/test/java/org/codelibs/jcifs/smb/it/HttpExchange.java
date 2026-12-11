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
package org.codelibs.jcifs.smb.it;

import java.util.Arrays;
import java.nio.ByteOrder;
import java.nio.ByteBuffer;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

/**
 * Stand-ins for the servlet container, for the tests that drive the NTLM HTTP classes against a real server.
 */
final class HttpExchange {

    final HttpServletRequest request = mock(HttpServletRequest.class);
    final HttpServletResponse response = mock(HttpServletResponse.class);
    private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    private final StringWriter text = new StringWriter();
    private int status = HttpServletResponse.SC_OK;
    private String challenge;

    HttpExchange(final Client client, final String authorization, final String path) throws IOException {
        when(this.request.getMethod()).thenReturn("GET");
        when(this.request.getHeader("Authorization")).thenReturn(authorization);
        when(this.request.getSession()).thenReturn(client.session);
        when(this.request.getSession(anyBoolean())).thenReturn(client.session);
        when(this.request.getPathInfo()).thenReturn(path);
        when(this.request.getRequestURL()).thenAnswer(i -> new StringBuffer("http://localhost/ne").append(path));
        when(this.request.getRequestURI()).thenReturn("/ne" + path);
        when(this.request.getContextPath()).thenReturn("");
        when(this.request.getServletPath()).thenReturn("/ne");
        doAnswer(i -> this.status = i.getArgument(0)).when(this.response).setStatus(anyInt());
        doAnswer(i -> this.status = i.getArgument(0)).when(this.response).sendError(anyInt());
        doAnswer(i -> {
            if ("WWW-Authenticate".equals(i.getArgument(0)) && i.<String> getArgument(1).startsWith("NTLM ")) {
                this.challenge = i.getArgument(1);
            }
            return null;
        }).when(this.response).setHeader(anyString(), any());
        when(this.response.getWriter()).thenReturn(new PrintWriter(this.text, true));
        when(this.response.getOutputStream()).thenReturn(new ServletOutputStream() {
            @Override
            public void write(final int b) {
                HttpExchange.this.bytes.write(b);
            }

            @Override
            public boolean isReady() {
                return true;
            }

            @Override
            public void setWriteListener(final WriteListener listener) {
                // not asynchronous
            }
        });
    }

    int status() {
        return this.status;
    }

    /** @return the NTLM message the server side answered with */
    byte[] challenge() {
        return Base64.getDecoder().decode(this.challenge.substring("NTLM ".length()));
    }

    String body() {
        return this.text + new String(this.bytes.toByteArray(), StandardCharsets.UTF_8);
    }

    /** One browser: the HTTP session survives between its requests. */
    static final class Client {
        final Map<String, Object> attributes = new HashMap<>();
        final HttpSession session = mock(HttpSession.class);

        Client() {
            when(this.session.getAttribute(anyString())).thenAnswer(i -> this.attributes.get(i.<String> getArgument(0)));
            doAnswer(i -> this.attributes.put(i.getArgument(0), i.getArgument(1))).when(this.session).setAttribute(anyString(), any());
            doAnswer(i -> this.attributes.remove(i.<String> getArgument(0))).when(this.session).removeAttribute(anyString());
        }
    }

    static String basic(final String user, final String password) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ':' + password).getBytes(StandardCharsets.UTF_8));
    }

    static String ntlm(final byte[] message) {
        return "NTLM " + Base64.getEncoder().encodeToString(message);
    }

    static ServletConfig servletConfig(final Map<String, String> params) throws ServletException {
        final ServletConfig config = mock(ServletConfig.class);
        when(config.getInitParameterNames()).thenAnswer(i -> Collections.enumeration(params.keySet()));
        when(config.getInitParameter(anyString())).thenAnswer(i -> params.get(i.<String> getArgument(0)));
        when(config.getServletContext()).thenReturn(mock(ServletContext.class));
        return config;
    }

    static FilterConfig filterConfig(final Map<String, String> params) {
        final FilterConfig config = mock(FilterConfig.class);
        when(config.getInitParameterNames()).thenAnswer(i -> Collections.enumeration(params.keySet()));
        when(config.getInitParameter(anyString())).thenAnswer(i -> params.get(i.<String> getArgument(0)));
        return config;
    }

    /** A message with 24 byte responses that were not computed from any password. */
    static byte[] forged(final String user) {
        final byte[] name = user.getBytes(StandardCharsets.UTF_16LE);
        final byte[] responses = new byte[48];
        Arrays.fill(responses, (byte) 7);
        final ByteBuffer message = ByteBuffer.allocate(64 + responses.length + name.length).order(ByteOrder.LITTLE_ENDIAN);
        message.put("NTLMSSP\0".getBytes(StandardCharsets.US_ASCII)).putInt(3);
        final int[][] fields = { { 24, 64 }, { 24, 88 }, { 0, 64 }, { name.length, 112 }, { 0, 64 }, { 0, 64 } };
        for (final int[] field : fields) { // LM, NT, domain, user, workstation, session key
            message.putShort((short) field[0]).putShort((short) field[0]).putInt(field[1]);
        }
        message.putInt(0x00000001); // Unicode strings
        message.position(64);
        message.put(responses).put(name);
        return message.array();
    }
}
