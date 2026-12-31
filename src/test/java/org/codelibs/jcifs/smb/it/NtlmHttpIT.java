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

import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.util.transport.Transport;
import java.util.List;
import static org.codelibs.jcifs.smb.it.HttpExchange.ntlm;
import static org.codelibs.jcifs.smb.it.HttpExchange.forged;
import static org.codelibs.jcifs.smb.it.HttpExchange.basic;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb.http.NetworkExplorer;
import org.codelibs.jcifs.smb.http.NtlmHttpFilter;
import org.codelibs.jcifs.smb.http.NtlmServlet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Basic authentication through the NTLM HTTP classes against a real server, which maps unknown users to its guest
 * account.
 */
@RequiresBackend(SmbBackend.SAMBA)
@SuppressWarnings("deprecation")
class NtlmHttpIT extends AbstractSmbIT {

    enum Kind {
        SERVLET, FILTER, EXPLORER
    }

    /** One deployed instance of a class under test. */
    private static final class App {
        private final Kind kind;
        private final Object target;
        private final CIFSContext context;
        private boolean passed;

        App(final Kind kind) throws Exception {
            this.kind = kind;
            final Map<String, String> params = new HashMap<>();
            final Properties defaults = server().defaultProperties();
            defaults.stringPropertyNames().forEach(name -> params.put(name, defaults.getProperty(name)));
            params.put("jcifs.http.domainController", server().host());
            params.put("jcifs.http.enableBasic", "true");
            params.put("jcifs.http.insecureBasic", "true");
            switch (kind) {
            case SERVLET -> {
                final NtlmServlet servlet = new NtlmServlet() {
                    private static final long serialVersionUID = 1L;

                    @Override
                    protected void doGet(final HttpServletRequest req, final HttpServletResponse resp) {
                        App.this.passed = true;
                    }
                };
                servlet.init(HttpExchange.servletConfig(params));
                this.target = servlet;
                this.context = HttpContexts.redirect(servlet, NtlmServlet.class, server().host(), server().port());
            }
            case FILTER -> {
                // Basic authentication against an SMB2 server needs NTLMv2
                params.put("jcifs.lmCompatibility", "3");
                final NtlmHttpFilter filter = new NtlmHttpFilter();
                filter.init(HttpExchange.filterConfig(params));
                this.target = filter;
                this.context = HttpContexts.redirect(filter, NtlmHttpFilter.class, server().host(), server().port());
            }
            default -> {
                final NetworkExplorer explorer = new NetworkExplorer();
                explorer.init(HttpExchange.servletConfig(params));
                this.target = explorer;
                this.context = HttpContexts.redirect(explorer, NetworkExplorer.class, server().host(), server().port());
            }
            }
        }

        /** @return whether the request reached the protected content */
        boolean request(final HttpExchange.Client client, final String authorization, final String share) throws Exception {
            final String path = "/" + server().host() + ':' + server().port() + '/' + share + '/';
            final HttpExchange exchange = new HttpExchange(client, authorization, path);
            this.passed = false;
            switch (this.kind) {
            case SERVLET -> ((NtlmServlet) this.target).service(exchange.request, exchange.response);
            case FILTER -> ((NtlmHttpFilter) this.target).doFilter(exchange.request, exchange.response, (req, resp) -> this.passed = true);
            default -> {
                ((NetworkExplorer) this.target).doGet(exchange.request, exchange.response);
                this.passed = exchange.status() == HttpServletResponse.SC_OK && exchange.body().contains("<html>");
            }
            }
            if (!this.passed) {
                assertEquals(HttpServletResponse.SC_UNAUTHORIZED, exchange.status());
            }
            return this.passed;
        }
    }

    // needs NTLMv2; NtlmHttpSmb1IT covers the HTTP classes over SMB1
    @RequiresDialect(DialectVersion.SMB202)
    @ParameterizedTest
    @EnumSource(Kind.class)
    void onlyTheRightPasswordGetsIn(final Kind kind) throws Exception {
        final App app = new App(kind);
        final String user = server().user();
        final String password = server().password();
        final String[] refused =
                { basic(user, "wrong"), basic("nosuchuser", "wrong"), basic("nosuchuser", ""), basic(user, ""), basic("", ""),
                        basic("\\", ""), basic("guest", "x"), basic("\u0000", ""), basic("\u0000", "x"), basic(user + "\u0000x", "wrong") };

        for (int round = 0; round < 2; round++) {
            for (final String authorization : refused) {
                final HttpExchange.Client client = new HttpExchange.Client();

                assertFalse(app.request(client, authorization, "public"), authorization);
                assertTrue(client.attributes.isEmpty(), authorization);
                assertFalse(app.request(client, null, "public"), "afterwards: " + authorization);
            }
            final HttpExchange.Client client = new HttpExchange.Client();
            assertTrue(app.request(client, basic(user, password), "public"), "valid password");
            assertTrue(app.request(client, null, "public"), "same HTTP session");
        }
    }

    // needs NTLMv2; NtlmHttpSmb1IT covers the HTTP classes over SMB1
    @RequiresDialect(DialectVersion.SMB202)
    @ParameterizedTest
    @EnumSource(Kind.class)
    void rejectedPasswordsLeaveNoSessionsBehind(final Kind kind) throws Exception {
        final App app = new App(kind);

        for (int i = 0; i < 50; i++) {
            assertFalse(app.request(new HttpExchange.Client(), basic(server().user(), "wrong" + i), "public"));
        }

        assertTrue(HttpContexts.pooledSessions(app.context) <= 1, "sessions: " + HttpContexts.pooledSessions(app.context));
    }

    // needs NTLMv2; NtlmHttpSmb1IT covers the HTTP classes over SMB1
    @RequiresDialect(DialectVersion.SMB202)
    @ParameterizedTest
    @EnumSource(value = Kind.class, names = { "SERVLET", "FILTER" })
    void anNtlmMessageThatCannotBeForwardedLeavesTheSharedConnectionAlone(final Kind kind) throws Exception {
        final App app = new App(kind);
        final String valid = basic(server().user(), server().password());
        assertTrue(app.request(new HttpExchange.Client(), valid, "public"));
        final List<Transport> pooled = HttpContexts.transports(app.context);

        assertFalse(app.request(new HttpExchange.Client(), ntlm(forged(server().user())), "public"));

        pooled.forEach(transport -> assertFalse(transport.isDisconnected(), transport.toString()));
        assertTrue(app.request(new HttpExchange.Client(), valid, "public"));
        assertEquals(pooled, HttpContexts.transports(app.context));
    }

    @Test
    void explorerReadsWithTheClientsOwnRights() throws Exception {
        final App app = new App(Kind.EXPLORER);
        final String other = SmbServerResolver.secondaryUser();
        final String authorization = basic(other, server().password());

        assertTrue(app.request(new HttpExchange.Client(), authorization, other + "private"));
        assertFalse(app.request(new HttpExchange.Client(), authorization, server().user() + "private"));
    }
}
