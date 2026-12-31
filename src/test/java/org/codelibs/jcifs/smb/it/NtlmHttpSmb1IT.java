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

import org.codelibs.jcifs.smb.util.transport.Transport;
import java.util.List;
import static org.codelibs.jcifs.smb.it.HttpExchange.basic;
import static org.codelibs.jcifs.smb.it.HttpExchange.forged;
import static org.codelibs.jcifs.smb.it.HttpExchange.ntlm;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mockStatic;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb1.Config;
import org.codelibs.jcifs.smb1.NtlmPasswordAuthentication;
import org.codelibs.jcifs.smb1.SmbSession;
import org.codelibs.jcifs.smb1.UniAddress;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * The NTLM HTTP classes against real SMB1 servers that accept NTLMv1, which is the only setup in which they forward an
 * NTLM handshake. One server requires signing and one does not: they treat unusual logons differently.
 *
 * <p>
 * The shared server does not normally accept SMB1, so this class starts its own two servers from the same image.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
@SuppressWarnings("deprecation")
class NtlmHttpSmb1IT {

    enum Signing {
        auto, mandatory
    }

    enum Kind {
        SERVLET, FILTER, EXPLORER
    }

    private static final String USER = "testuser1";
    private static final String PASSWORD = "Public-Fixture-Not-A-Secret-1!";

    private static final Map<Signing, GenericContainer<?>> SERVERS = new HashMap<>();

    private static final Properties SAVED = new Properties();

    @BeforeAll
    static void startServers() throws IOException {
        // the legacy classes read these once for the whole JVM, as the legacy filter would set them
        try (ByteArrayOutputStream settings = new ByteArrayOutputStream()) {
            Config.store(settings, "saved");
            SAVED.load(new ByteArrayInputStream(settings.toByteArray()));
        }
        Config.setProperty("jcifs.lmCompatibility", "0");
        Config.setProperty("jcifs.client.useExtendedSecurity", "false");
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the SMB1 servers");
            Assumptions.abort("no Docker daemon is available to start the SMB1 servers");
        }
        for (final Signing signing : Signing.values()) {
            final GenericContainer<?> server = server(signing);
            SERVERS.put(signing, server);
            server.start();
        }
    }

    private static GenericContainer<?> server(final Signing signing) throws IOException {
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        final String conf = replace(
                replace(replace(base, "server min protocol = SMB2_02", "server min protocol = NT1"), "server max protocol = SMB3_11",
                        "server max protocol = NT1\n   ntlm auth = ntlmv1-permitted"),
                "server signing = mandatory", "server signing = " + signing);
        return new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withCopyToContainer(Transferable.of(conf), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
    }

    private static String replace(final String text, final String from, final String to) {
        assertTrue(text.contains(from), "smb.conf no longer contains: " + from);
        return text.replace(from, to);
    }

    @AfterAll
    static void stopServers() {
        SERVERS.values().forEach(GenericContainer::stop);
        SERVERS.clear();
        Config.setProperties(SAVED);
    }

    private static String host(final Signing signing) {
        return SERVERS.get(signing).getHost();
    }

    private static int port(final Signing signing) {
        return SERVERS.get(signing).getMappedPort(445);
    }

    /** Sends the legacy static logon calls, which always use port 445, to the mapped port. */
    private static MockedStatic<SmbSession> redirectLegacyLogons(final int port) {
        return mockStatic(SmbSession.class, invocation -> {
            final String name = invocation.getMethod().getName();
            final Object[] args = invocation.getArguments();
            if ("logon".equals(name) && args.length == 2) {
                SmbSession.logon((UniAddress) args[0], port, (NtlmPasswordAuthentication) args[1]);
                return null;
            }
            if ("getChallenge".equals(name) && args.length == 1) {
                return SmbSession.getChallenge((UniAddress) args[0], port);
            }
            return invocation.callRealMethod();
        });
    }

    /** Plays the browser's side of an NTLM handshake. */
    private interface Browser {
        byte[] negotiate() throws Exception;

        byte[] authenticate(byte[] challenge, String password) throws Exception;
    }

    private static Browser browser() throws Exception {
        final Properties p = new Properties();
        p.setProperty("jcifs.lmCompatibility", "0");
        final CIFSContext context = new BaseContext(new PropertyConfiguration(p));
        return new Browser() {
            @Override
            public byte[] negotiate() {
                return new org.codelibs.jcifs.smb.ntlmssp.Type1Message(context).toByteArray();
            }

            @Override
            public byte[] authenticate(final byte[] challenge, final String password) throws Exception {
                final org.codelibs.jcifs.smb.ntlmssp.Type2Message type2 = new org.codelibs.jcifs.smb.ntlmssp.Type2Message(challenge);
                return new org.codelibs.jcifs.smb.ntlmssp.Type3Message(context, type2, null, password, "WORKGROUP", USER, "WS",
                        type2.getFlags()).toByteArray();
            }
        };
    }

    /** One deployed instance of a class under test. */
    private interface App {
        /** @return whether the request reached the protected content */
        boolean request(HttpExchange.Client client, String authorization, HttpExchange[] seen) throws Exception;
    }

    private static Map<String, String> params(final Signing signing) {
        final Map<String, String> params = new HashMap<>();
        params.put("jcifs.client.minVersion", "SMB1");
        params.put("jcifs.http.domainController", host(signing));
        params.put("jcifs.http.enableBasic", "true");
        params.put("jcifs.http.insecureBasic", "true");
        return params;
    }

    private static App currentFilter(final Signing signing) throws Exception {
        return currentFilter(signing, params(signing));
    }

    private static App currentFilter(final Signing signing, final Map<String, String> params) throws Exception {
        final org.codelibs.jcifs.smb.http.NtlmHttpFilter filter = new org.codelibs.jcifs.smb.http.NtlmHttpFilter();
        filter.init(HttpExchange.filterConfig(params));
        HttpContexts.redirect(filter, org.codelibs.jcifs.smb.http.NtlmHttpFilter.class, host(signing), port(signing));
        return (client, authorization, seen) -> {
            final HttpExchange exchange = new HttpExchange(client, authorization, "/");
            seen[0] = exchange;
            final boolean[] passed = new boolean[1];
            filter.doFilter(exchange.request, exchange.response, (req, resp) -> passed[0] = true);
            return passed[0];
        };
    }

    @ParameterizedTest
    @EnumSource(Signing.class)
    void currentServletRefusesAnNtlmMessageOnASharedConnection(final Signing signing) throws Exception {
        // the servlet leaves extended security on, so a forwarded NTLM response cannot be used at all
        final Map<String, String> params = params(signing);
        params.put("jcifs.client.maxVersion", "SMB1");
        final boolean[] passed = new boolean[1];
        final org.codelibs.jcifs.smb.http.NtlmServlet servlet = new org.codelibs.jcifs.smb.http.NtlmServlet() {
            private static final long serialVersionUID = 1L;

            @Override
            protected void doGet(final jakarta.servlet.http.HttpServletRequest req, final jakarta.servlet.http.HttpServletResponse resp) {
                passed[0] = true;
            }
        };
        servlet.init(HttpExchange.servletConfig(params));
        final CIFSContext context =
                HttpContexts.redirect(servlet, org.codelibs.jcifs.smb.http.NtlmServlet.class, host(signing), port(signing));
        final App app = (client, authorization, seen) -> {
            final HttpExchange exchange = new HttpExchange(client, authorization, "/");
            seen[0] = exchange;
            passed[0] = false;
            servlet.service(exchange.request, exchange.response);
            return passed[0];
        };
        assertTrue(app.request(new HttpExchange.Client(), basic(USER, PASSWORD), new HttpExchange[1]));
        final List<Transport> pooled = HttpContexts.transports(context);
        final HttpExchange[] seen = new HttpExchange[1];

        assertFalse(app.request(new HttpExchange.Client(), ntlm(forged(USER)), seen));

        assertEquals(401, seen[0].status());
        pooled.forEach(transport -> assertFalse(transport.isDisconnected(), transport.toString()));
        // without signing the challenge may have opened a connection of its own
        final List<Transport> afterwards = HttpContexts.transports(context);
        assertTrue(afterwards.containsAll(pooled));
        assertTrue(app.request(new HttpExchange.Client(), basic(USER, PASSWORD), new HttpExchange[1]));
        assertEquals(afterwards, HttpContexts.transports(context));
    }

    private static App legacy(final Kind kind, final Signing signing) throws Exception {
        final Map<String, String> params = params(signing);
        params.remove("jcifs.client.minVersion");
        final boolean[] passed = new boolean[1];
        final Object target;
        switch (kind) {
        case SERVLET -> {
            final org.codelibs.jcifs.smb1.http.NtlmServlet servlet = new org.codelibs.jcifs.smb1.http.NtlmServlet() {
                private static final long serialVersionUID = 1L;

                @Override
                protected void doGet(final jakarta.servlet.http.HttpServletRequest req,
                        final jakarta.servlet.http.HttpServletResponse resp) {
                    passed[0] = true;
                }
            };
            servlet.init(HttpExchange.servletConfig(params));
            target = servlet;
        }
        case FILTER -> {
            final org.codelibs.jcifs.smb1.http.NtlmHttpFilter filter = new org.codelibs.jcifs.smb1.http.NtlmHttpFilter();
            filter.init(HttpExchange.filterConfig(params));
            target = filter;
        }
        default -> {
            final org.codelibs.jcifs.smb1.http.NetworkExplorer explorer = new org.codelibs.jcifs.smb1.http.NetworkExplorer();
            explorer.init(HttpExchange.servletConfig(params));
            target = explorer;
        }
        }
        return (client, authorization, seen) -> {
            // the explorer lists the shares of the server named in the path
            final String path = "/" + host(signing) + ':' + port(signing) + '/';
            final HttpExchange exchange = new HttpExchange(client, authorization, kind == Kind.EXPLORER ? path : "/");
            seen[0] = exchange;
            passed[0] = false;
            final UniAddress address = UniAddress.getByName(host(signing));
            try (MockedStatic<SmbSession> logons = redirectLegacyLogons(port(signing));
                    MockedStatic<UniAddress> names = mockStatic(UniAddress.class, Mockito.CALLS_REAL_METHODS)) {
                names.when(() -> UniAddress.getByName(anyString(), anyBoolean())).thenReturn(address);
                switch (kind) {
                case SERVLET -> ((org.codelibs.jcifs.smb1.http.NtlmServlet) target).service(exchange.request, exchange.response);
                case FILTER -> ((org.codelibs.jcifs.smb1.http.NtlmHttpFilter) target).doFilter(exchange.request, exchange.response,
                        (req, resp) -> passed[0] = true);
                default -> {
                    ((org.codelibs.jcifs.smb1.http.NetworkExplorer) target).doGet(exchange.request, exchange.response);
                    passed[0] = exchange.status() == 200 && exchange.body().contains("public");
                }
                }
            } catch (final UnknownHostException e) {
                throw new AssertionError(e);
            }
            return passed[0];
        };
    }

    private static void assertOnlyValidBasicGetsIn(final App app) throws Exception {
        final String[] refused = { basic(USER, "wrong"), basic("nosuchuser", "wrong"), basic("nosuchuser", ""), basic(USER, ""),
                basic("", ""), basic("\\", ""), basic("WORKGROUP\\x\\", ""), basic("guest", "x"), basic("\u0000", ""), basic("\u0000", "x"),
                basic("WORKGROUP\\\u0000", ""), ntlm(forged("")), ntlm(forged("guest")), ntlm(forged("\u0000")), ntlm(forged(USER)),
                ntlm(forged("nosuchuser")) };
        for (final String authorization : refused) {
            final HttpExchange.Client client = new HttpExchange.Client();
            final HttpExchange[] seen = new HttpExchange[1];

            assertFalse(app.request(client, authorization, seen), authorization);
            assertEquals(401, seen[0].status(), authorization);
            assertFalse(app.request(client, null, seen), "afterwards: " + authorization);
        }
        assertTrue(app.request(new HttpExchange.Client(), basic(USER, PASSWORD), new HttpExchange[1]), "valid password");
    }

    private static void assertHandshake(final App app) throws Exception {
        final Browser browser = browser();
        for (final String password : new String[] { "wrong", PASSWORD }) {
            final HttpExchange.Client client = new HttpExchange.Client();
            final HttpExchange[] seen = new HttpExchange[1];
            assertFalse(app.request(client, ntlm(browser.negotiate()), seen));

            final byte[] authenticate = browser.authenticate(seen[0].challenge(), password);

            assertEquals(PASSWORD.equals(password), app.request(client, ntlm(authenticate), seen), password);
        }
    }

    @ParameterizedTest
    @EnumSource(Signing.class)
    void currentFilterAcceptsOnlyTheRightPassword(final Signing signing) throws Exception {
        assertOnlyValidBasicGetsIn(currentFilter(signing));
    }

    @Test
    void currentFilterForwardsAnNtlmHandshake() throws Exception {
        // without a service account the challenge and the logon share a connection only when signing is required
        assertHandshake(currentFilter(Signing.mandatory));
    }

    @Test
    void currentFilterWithAServiceAccountForwardsAnNtlmHandshake() throws Exception {
        final Map<String, String> params = params(Signing.mandatory);
        params.put("jcifs.client.username", USER);
        params.put("jcifs.client.password", PASSWORD);
        assertHandshake(currentFilter(Signing.mandatory, params));
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void legacyClassesAcceptOnlyTheRightPassword(final Kind kind) throws Exception {
        for (final Signing signing : Signing.values()) {
            if (kind == Kind.EXPLORER && signing == Signing.mandatory) {
                continue; // without extended security the legacy client cannot sign its listing requests
            }
            assertOnlyValidBasicGetsIn(legacy(kind, signing));
        }
    }

    @Test
    void legacyFilterForwardsAnNtlmHandshake() throws Exception {
        assertHandshake(legacy(Kind.FILTER, Signing.auto));
    }

    @Test
    void legacySessionSurvivesAnUncheckedFailure() throws Exception {
        // a server of its own: only a connection that has not set up signing yet computes a key from the message
        try (GenericContainer<?> fresh = server(Signing.mandatory)) {
            fresh.start();
            final UniAddress address = UniAddress.getByName(fresh.getHost());
            final int port = fresh.getMappedPort(445);
            final byte[] challenge = SmbSession.getChallenge(address, port);
            final NtlmPasswordAuthentication truncated = new NtlmPasswordAuthentication("", USER, challenge, new byte[24], new byte[1]);

            // a session left in the connecting state makes the second attempt wait for ever
            assertTimeoutPreemptively(Duration.ofSeconds(60), () -> {
                assertThrows(RuntimeException.class, () -> SmbSession.logon(address, port, truncated));
                assertThrows(RuntimeException.class, () -> SmbSession.logon(address, port, truncated));
            });
        }
    }
}
