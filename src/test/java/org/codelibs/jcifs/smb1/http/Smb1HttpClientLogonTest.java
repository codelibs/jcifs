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
package org.codelibs.jcifs.smb1.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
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
import java.util.Properties;

import org.codelibs.jcifs.smb1.Config;
import org.codelibs.jcifs.smb1.NtlmPasswordAuthentication;
import org.codelibs.jcifs.smb1.SmbAuthException;
import org.codelibs.jcifs.smb1.SmbFile;
import org.codelibs.jcifs.smb1.SmbSession;
import org.codelibs.jcifs.smb1.UniAddress;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;

import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

/**
 * The legacy NTLM HTTP classes against a stand-in server that accepts only the user {@code alice} with the right
 * password or response.
 */
@SuppressWarnings("deprecation")
class Smb1HttpClientLogonTest {

    private static final byte[] CHALLENGE = { 1, 2, 3, 4, 5, 6, 7, 8 };
    private static final byte GOOD = 0x07;
    private static final byte BAD = 0x08;

    enum Kind {
        SERVLET, FILTER, EXPLORER
    }

    private byte[] savedConfig;

    @BeforeAll
    static void initializeStaticDefaults() throws ClassNotFoundException {
        // these read the global configuration once: do so before any class under test changes it
        for (final String name : new String[] { "SmbConstants", "NtlmPasswordAuthentication", "SmbTransport", "SmbSession" }) {
            Class.forName("org.codelibs.jcifs.smb1." + name, true, Smb1HttpClientLogonTest.class.getClassLoader());
        }
    }

    @BeforeEach
    void saveConfig() throws IOException {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        Config.store(out, "saved");
        this.savedConfig = out.toByteArray();
    }

    @AfterEach
    void restoreConfig() throws IOException {
        final Properties saved = new Properties();
        saved.load(new ByteArrayInputStream(this.savedConfig));
        Config.setProperties(saved);
    }

    /** One initialized instance of a class under test. */
    private static final class App {
        private final Kind kind;
        private final List<NtlmPasswordAuthentication> loggedOn = new ArrayList<>();
        private final List<List<?>> files = new ArrayList<>();
        private final Map<String, Object> attributes = new HashMap<>();
        private final HttpSession session = mock(HttpSession.class);
        private HttpServletResponse response;
        private Object target;
        private boolean served;

        App(final Kind kind) throws Exception {
            this(kind, Map.of());
        }

        App(final Kind kind, final Map<String, String> extra) throws Exception {
            this.kind = kind;
            final Map<String, String> params = new HashMap<>();
            params.put("jcifs.client.domain", "DOMAIN");
            params.put("jcifs.http.domainController", "127.0.0.1");
            params.put("jcifs.http.enableBasic", "true");
            params.put("jcifs.http.insecureBasic", "true");
            params.putAll(extra);
            final ServletConfig servletConfig = mock(ServletConfig.class);
            when(servletConfig.getInitParameterNames()).thenAnswer(i -> Collections.enumeration(params.keySet()));
            when(servletConfig.getInitParameter(anyString())).thenAnswer(i -> params.get(i.<String> getArgument(0)));
            when(servletConfig.getServletContext()).thenReturn(mock(ServletContext.class));
            switch (kind) {
            case SERVLET -> {
                final NtlmServlet servlet = new NtlmServlet() {
                    private static final long serialVersionUID = 1L;

                    @Override
                    protected void doGet(final HttpServletRequest req, final HttpServletResponse resp) {
                        App.this.served = true;
                    }
                };
                servlet.init(servletConfig);
                this.target = servlet;
            }
            case FILTER -> {
                final FilterConfig config = mock(FilterConfig.class);
                when(config.getInitParameterNames()).thenAnswer(i -> Collections.enumeration(params.keySet()));
                when(config.getInitParameter(anyString())).thenAnswer(i -> params.get(i.<String> getArgument(0)));
                final NtlmHttpFilter filter = new NtlmHttpFilter();
                filter.init(config);
                this.target = filter;
            }
            case EXPLORER -> {
                final NetworkExplorer explorer = new NetworkExplorer();
                explorer.init(servletConfig);
                this.target = explorer;
            }
            }
            when(this.session.getAttribute(anyString())).thenAnswer(i -> this.attributes.get(i.<String> getArgument(0)));
            doAnswer(i -> this.attributes.put(i.getArgument(0), i.getArgument(1))).when(this.session).setAttribute(anyString(), any());
        }

        private static boolean isAlice(final NtlmPasswordAuthentication auth) {
            if (!"alice".equals(auth.getUsername())) {
                return false;
            }
            final byte[] nt = auth.getPassword() == null ? auth.getUnicodeHash(CHALLENGE) : null;
            return nt == null ? "secret".equals(auth.getPassword()) : nt.length >= 24 && nt[0] == GOOD;
        }

        void send(final String authorization) throws Exception {
            final HttpServletRequest request = mock(HttpServletRequest.class);
            this.response = mock(HttpServletResponse.class);
            when(request.getMethod()).thenReturn("GET");
            when(request.getHeader("Authorization")).thenReturn(authorization);
            when(request.getSession()).thenReturn(this.session);
            when(request.getSession(false)).thenReturn(this.session);
            when(request.getPathInfo()).thenReturn("/127.0.0.1/share/");
            try (MockedStatic<SmbSession> server = mockStatic(SmbSession.class);
                    MockedConstruction<SmbFile> content =
                            mockConstruction(SmbFile.class, (file, context) -> this.files.add(context.arguments()))) {
                server.when(() -> SmbSession.getChallenge(any(UniAddress.class))).thenReturn(CHALLENGE);
                server.when(() -> SmbSession.logon(any(UniAddress.class), any(NtlmPasswordAuthentication.class))).thenAnswer(i -> {
                    final NtlmPasswordAuthentication auth = i.getArgument(1);
                    this.loggedOn.add(auth);
                    if (!isAlice(auth)) {
                        throw mock(SmbAuthException.class);
                    }
                    return null;
                });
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
                        // the content is a stand-in: only the decision to read it matters here
                        if (this.files.isEmpty()) {
                            throw e;
                        }
                    }
                    this.served = !this.files.isEmpty();
                }
                }
            }
        }

        void assertRefused() {
            assertFalse(this.served, "content was served");
            assertTrue(this.attributes.keySet().stream().allMatch("NtlmHttpChal"::equals), "identity was stored: " + this.attributes);
            verify(this.response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        }

        void assertAccepted() {
            assertTrue(this.served, "content was not served");
            verify(this.response, never()).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        }

        void assertLoggedOnAs(final String user) {
            assertEquals(1, this.loggedOn.size(), "logons");
            assertEquals(user, this.loggedOn.get(0).getUsername());
        }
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
        final App app = new App(kind);

        app.send(basic("alice:wrong"));

        app.assertLoggedOnAs("alice");
        app.assertRefused();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void unknownUserIsRefused(final Kind kind) throws Exception {
        final App app = new App(kind);

        app.send(basic("mallory:secret"));

        app.assertLoggedOnAs("mallory");
        app.assertRefused();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void correctPasswordIsAccepted(final Kind kind) throws Exception {
        final App app = new App(kind);

        app.send(basic("alice:secret"));

        app.assertLoggedOnAs("alice");
        app.assertAccepted();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void wrongNtlmResponseIsRefused(final Kind kind) throws Exception {
        final App app = new App(kind);

        app.send(ntlm("alice", 24, BAD));

        app.assertLoggedOnAs("alice");
        app.assertRefused();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void ntlmResponseIsForwardedToTheServer(final Kind kind) throws Exception {
        for (final int length : new int[] { 24, 48 }) {
            final App app = new App(kind);

            app.send(ntlm("alice", length, GOOD));

            app.assertLoggedOnAs("alice");
            app.assertAccepted();
        }
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void shortNtlmResponseNeverReachesTheServer(final Kind kind) throws Exception {
        for (final int length : new int[] { 0, 1, 23 }) {
            final App app = new App(kind);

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
            final App app = new App(kind);

            app.send(basic(userPassword));

            assertTrue(app.loggedOn.isEmpty(), kind + " asked the server");
            app.assertRefused();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "guest", "\u0000", "alice\u0000x" })
    void ambiguousNtlmNamesNeverReachTheServer(final String user) throws Exception {
        for (final Kind kind : Kind.values()) {
            final App app = new App(kind);

            app.send(ntlm(user, 24, GOOD));

            assertTrue(app.loggedOn.isEmpty(), kind + " asked the server");
            app.assertRefused();
        }
    }

    @Test
    void explorerReadsAsTheClientWithoutConfiguredAccount() throws Exception {
        final App app = new App(Kind.EXPLORER);

        app.send(basic("alice:secret"));

        assertSame(app.loggedOn.get(0), app.files.get(0).get(1));
    }

    @Test
    void explorerWithConfiguredAccountDoesNotLogOnForTheClient() throws Exception {
        final App app = new App(Kind.EXPLORER, Map.of("jcifs.client.username", "service", "jcifs.client.password", "pw"));

        app.send(basic("alice:wrong"));

        assertTrue(app.loggedOn.isEmpty());
        verify(app.response, never()).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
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
