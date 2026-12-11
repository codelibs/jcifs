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
package org.codelibs.jcifs.smb.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.NameServiceClient;
import org.codelibs.jcifs.smb.NetbiosAddress;
import org.codelibs.jcifs.smb.SmbTransportPool;
import org.codelibs.jcifs.smb.impl.NtlmPasswordAuthentication;
import org.codelibs.jcifs.smb.impl.SmbAuthException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

/**
 * The NTLM HTTP classes against a stand-in server that accepts the application's own context, and otherwise only the
 * user {@code alice} with the right password or response. Whatever the classes let in, the server must have been asked
 * about the client's own credentials.
 */
@SuppressWarnings("deprecation")
class NtlmHttpClientLogonTest {

    private static final byte[] CHALLENGE = { 1, 2, 3, 4, 5, 6, 7, 8 };
    private static final byte GOOD = 0x07;
    private static final byte BAD = 0x08;

    enum Kind {
        SERVLET, FILTER, EXPLORER
    }

    /** One initialized instance of a class under test, wired to the stand-in server. */
    private static final class App {
        private final Kind kind;
        private final SmbTransportPool pool = mock(SmbTransportPool.class);
        private final NameServiceClient names = mock(NameServiceClient.class);
        private final List<Object> loggedOn = new ArrayList<>();
        private final Map<String, Object> attributes = new HashMap<>();
        private final HttpSession session = mock(HttpSession.class);
        private HttpServletResponse response;
        private CIFSContext context;
        private Object target;
        private boolean served;
        private String path = "/dc/share/";

        App(final Kind kind, final Map<String, String> extra) throws Exception {
            this.kind = kind;
            final Map<String, String> params = new HashMap<>();
            params.put("jcifs.client.domain", "DOMAIN");
            params.put("jcifs.http.domainController", "dc");
            params.put("jcifs.http.enableBasic", "true");
            params.put("jcifs.http.insecureBasic", "true");
            params.putAll(extra);
            switch (kind) {
            case SERVLET -> {
                final NtlmServlet servlet = new NtlmServlet() {
                    private static final long serialVersionUID = 1L;

                    @Override
                    protected void doGet(final HttpServletRequest req, final HttpServletResponse resp) {
                        App.this.served = true;
                    }
                };
                servlet.init(servletConfig(params));
                this.target = servlet;
                inject(NtlmServlet.class);
            }
            case FILTER -> {
                final FilterConfig config = mock(FilterConfig.class);
                when(config.getInitParameterNames()).thenAnswer(i -> Collections.enumeration(params.keySet()));
                when(config.getInitParameter(anyString())).thenAnswer(i -> params.get(i.<String> getArgument(0)));
                final NtlmHttpFilter filter = new NtlmHttpFilter();
                filter.init(config);
                this.target = filter;
                inject(NtlmHttpFilter.class);
            }
            case EXPLORER -> {
                final NetworkExplorer explorer = new NetworkExplorer();
                explorer.init(servletConfig(params));
                this.target = explorer;
                inject(NetworkExplorer.class);
            }
            }
            when(this.session.getAttribute(anyString())).thenAnswer(i -> this.attributes.get(i.<String> getArgument(0)));
            doAnswer(i -> this.attributes.put(i.getArgument(0), i.getArgument(1))).when(this.session).setAttribute(anyString(), any());
        }

        private static ServletConfig servletConfig(final Map<String, String> params) {
            final ServletConfig config = mock(ServletConfig.class);
            when(config.getInitParameterNames()).thenAnswer(i -> Collections.enumeration(params.keySet()));
            when(config.getInitParameter(anyString())).thenAnswer(i -> params.get(i.<String> getArgument(0)));
            when(config.getServletContext()).thenReturn(mock(ServletContext.class));
            return config;
        }

        private void inject(final Class<?> owner) throws Exception {
            final Field field = owner.getDeclaredField("transportContext");
            field.setAccessible(true);
            this.context = spy((CIFSContext) field.get(this.target));
            doReturn(this.pool).when(this.context).getTransportPool();
            doReturn(this.names).when(this.context).getNameServiceClient();
            field.set(this.target, this.context);

            when(this.names.getByName(anyString(), anyBoolean())).thenReturn(mock(Address.class));
            when(this.pool.getChallenge(any(), any())).thenReturn(CHALLENGE);
            // the explorer asks the master browser when the path names no server
            final NetbiosAddress master = mock(NetbiosAddress.class);
            when(master.getHostAddress()).thenReturn("10.0.0.1");
            when(this.names.getNbtByName(anyString(), anyInt(), any())).thenReturn(master);
            when(this.names.getByName(anyString())).thenReturn(mock(Address.class));
            doAnswer(i -> {
                final CIFSContext used = i.getArgument(0);
                this.loggedOn.add(used.getCredentials());
                if (used != this.context && !isAlice(used)) {
                    throw mock(SmbAuthException.class);
                }
                return null;
            }).when(this.pool).logon(any(CIFSContext.class), any(Address.class));
        }

        private static boolean isAlice(final CIFSContext used) throws Exception {
            if (!(used.getCredentials() instanceof NtlmPasswordAuthentication auth) || !"alice".equals(auth.getUsername())) {
                return false;
            }
            if (auth.areHashesExternal()) {
                final byte[] nt = auth.getUnicodeHash(used, CHALLENGE);
                return nt.length >= 24 && nt[0] == GOOD;
            }
            return "secret".equals(auth.getPassword());
        }

        void send(final String authorization) throws Exception {
            final HttpServletRequest request = mock(HttpServletRequest.class);
            this.response = mock(HttpServletResponse.class);
            when(request.getMethod()).thenReturn("GET");
            when(request.getHeader("Authorization")).thenReturn(authorization);
            when(request.getSession()).thenReturn(this.session);
            when(request.getSession(anyBoolean())).thenReturn(this.session);
            when(request.getPathInfo()).thenReturn(this.path);
            switch (this.kind) {
            case SERVLET -> ((HttpServlet) this.target).service(request, this.response);
            case FILTER -> {
                final FilterChain chain = (req, resp) -> this.served = true;
                ((NtlmHttpFilter) this.target).doFilter(request, this.response, chain);
            }
            case EXPLORER -> {
                try {
                    ((NetworkExplorer) this.target).doGet(request, this.response);
                } catch (final IOException | RuntimeException e) {
                    // there is no server to read the content from: only the decision to read it matters here
                    if (this.attributes.isEmpty()) {
                        throw e;
                    }
                }
                this.served = !this.attributes.isEmpty();
            }
            }
        }

        void assertRefused() {
            assertFalse(this.served, "content was served");
            assertTrue(this.attributes.isEmpty(), "identity was stored: " + this.attributes.keySet());
            verify(this.response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        }

        void assertAccepted() {
            assertTrue(this.served, "content was not served");
            verify(this.response, never()).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        }

        /** The server was asked exactly once, about the named user and not about the application. */
        void assertLoggedOnAs(final String user) {
            assertEquals(1, this.loggedOn.size(), "logons");
            assertEquals(user, ((NtlmPasswordAuthentication) this.loggedOn.get(0)).getUsername());
        }
    }

    private static App app(final Kind kind) throws Exception {
        return new App(kind, Map.of());
    }

    private static String basic(final String userPassword) {
        return "Basic " + Base64.getEncoder().encodeToString(userPassword.getBytes(StandardCharsets.US_ASCII));
    }

    private static String ntlm(final String user, final int length, final byte fill) {
        final byte[] name = user.getBytes(StandardCharsets.US_ASCII);
        final byte[] response = new byte[length];
        Arrays.fill(response, fill);
        final ByteBuffer message = ByteBuffer.allocate(64 + length + name.length).order(ByteOrder.LITTLE_ENDIAN);
        message.put("NTLMSSP\0".getBytes(StandardCharsets.US_ASCII)).putInt(3);
        final int[][] fields = { { length, 64 }, { length, 64 }, { 0, 64 }, { name.length, 64 + length }, { 0, 64 }, { 0, 64 } };
        for (final int[] field : fields) { // LM, NT, domain, user, workstation, session key
            message.putShort((short) field[0]).putShort((short) field[0]).putInt(field[1]);
        }
        message.putInt(0x00000002); // OEM strings
        message.position(64);
        message.put(response).put(name);
        return "NTLM " + Base64.getEncoder().encodeToString(message.array());
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void wrongPasswordIsRefused(final Kind kind) throws Exception {
        final App app = app(kind);

        app.send(basic("alice:wrong"));

        app.assertLoggedOnAs("alice");
        app.assertRefused();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void unknownUserIsRefused(final Kind kind) throws Exception {
        final App app = app(kind);

        app.send(basic("mallory:secret"));

        app.assertLoggedOnAs("mallory");
        app.assertRefused();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void correctPasswordIsAccepted(final Kind kind) throws Exception {
        final App app = app(kind);

        app.send(basic("alice:secret"));

        app.assertLoggedOnAs("alice");
        app.assertAccepted();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void wrongNtlmResponseIsRefused(final Kind kind) throws Exception {
        final App app = app(kind);

        app.send(ntlm("alice", 24, BAD));

        app.assertLoggedOnAs("alice");
        app.assertRefused();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void ntlmResponseIsForwardedToTheServer(final Kind kind) throws Exception {
        for (final int length : new int[] { 24, 48 }) {
            final App app = app(kind);

            app.send(ntlm("alice", length, GOOD));

            app.assertLoggedOnAs("alice");
            app.assertAccepted();
        }
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void shortNtlmResponseNeverReachesTheServer(final Kind kind) throws Exception {
        for (final int length : new int[] { 0, 1, 23 }) {
            final App app = app(kind);

            app.send(ntlm("alice", length, GOOD));

            assertTrue(app.loggedOn.isEmpty(), "logons for length " + length);
            app.assertRefused();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { ":", "\\:", "DOMAIN\\:x", "guest:x", "GUEST:", " :x", "\u0000:", "\u0000alice:secret",
            "DOMAIN\\\\alice:secret", "@alice:secret" })
    void ambiguousNamesNeverReachTheServer(final String userPassword) throws Exception {
        for (final Kind kind : Kind.values()) {
            final App app = app(kind);

            app.send(basic(userPassword));

            assertTrue(app.loggedOn.isEmpty(), kind + " asked the server");
            app.assertRefused();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "guest", "\u0000", "alice\u0000x" })
    void ambiguousNtlmNamesNeverReachTheServer(final String user) throws Exception {
        for (final Kind kind : Kind.values()) {
            final App app = app(kind);

            app.send(ntlm(user, 24, GOOD));

            assertTrue(app.loggedOn.isEmpty(), kind + " asked the server");
            app.assertRefused();
        }
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void guestFallbackCannotBeSwitchedOn(final Kind kind) throws Exception {
        final App app = new App(kind, Map.of("jcifs.client.allowGuestFallback", "true"));

        assertFalse(app.context.getConfig().isAllowGuestFallback());
    }

    @Test
    void explorerReadsAsTheClientWithoutConfiguredAccount() throws Exception {
        final App app = app(Kind.EXPLORER);

        app.send(basic("alice:secret"));

        // once to log on, once to read the content
        verify(app.context, times(2)).withCredentials(any());
    }

    @Test
    void explorerWithConfiguredAccountReadsAsThatAccount() throws Exception {
        final App app = new App(Kind.EXPLORER,
                Map.of("jcifs.client.username", "service", "jcifs.client.password", "pw", "jcifs.client.allowGuestFallback", "true"));
        app.attributes.put("npa-dc", "marker so that the unreachable content is tolerated");

        app.send(basic("alice:wrong"));

        assertTrue(app.loggedOn.isEmpty());
        verify(app.context, never()).withCredentials(any());
        verify(app.names, never()).getByName(anyString(), anyBoolean());
        assertTrue(app.context.getConfig().isAllowGuestFallback());
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = { "/" })
    void explorerRootAlsoRequiresALogon(final String path) throws Exception {
        final App refused = app(Kind.EXPLORER);
        refused.path = path;
        refused.send(basic("alice:wrong"));
        refused.assertLoggedOnAs("alice");
        refused.assertRefused();

        final App accepted = app(Kind.EXPLORER);
        accepted.path = path;
        accepted.send(basic("alice:secret"));
        accepted.assertAccepted();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void refusalOffersOnlyNtlmWhenBasicIsOff(final Kind kind) throws Exception {
        final App app = new App(kind, Map.of("jcifs.http.insecureBasic", "false"));

        app.send(ntlm("alice", 24, BAD));
        app.assertRefused();
        verify(app.response, never()).addHeader(anyString(), anyString());

        app.send(ntlm("guest", 24, GOOD));
        app.assertRefused();
        verify(app.response, never()).addHeader(anyString(), anyString());
    }
}
