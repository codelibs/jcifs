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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.NameCallback;
import javax.security.auth.callback.PasswordCallback;
import javax.security.auth.login.AppConfigurationEntry;
import javax.security.auth.login.Configuration;
import javax.security.auth.login.LoginContext;
import javax.security.auth.login.LoginException;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.JAASAuthenticator;
import org.codelibs.jcifs.smb.impl.Kerb5Authenticator;
import org.codelibs.jcifs.smb.impl.NtlmPasswordAuthenticator;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;

/**
 * Logons with a Kerberos ticket, against a Samba domain controller that takes no NTLM.
 */
@RequiresBackend(SmbBackend.SAMBA)
class KerberosIT extends AbstractSmbIT {

    private static final String REALM = "JCIFS.TEST";
    private static final String USER = "testuser1";
    private static final String PASSWORD = "Public-Fixture-Not-A-Secret-1!";
    private static final String KRB5_CONF = "java.security.krb5.conf";

    private static GenericContainer<?> domainController;
    private static Path krb5Conf;
    private static String previousKrb5Conf;
    private static Subject subject;

    @BeforeAll
    static void startDomain() throws Exception {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the domain controller");
            Assumptions.abort("no Docker daemon is available to start the domain controller");
        }
        // the tests choose their dialects themselves, so a pinned run would only repeat them
        Assumptions.assumeTrue(server().pinnedDialect() == null, "these tests do not follow the pinned dialect");
        domainController = new GenericContainer<>(
                new ImageFromDockerfile("jcifs-it-samba-dc:test", false).withFileFromPath(".", Path.of("build_helpers", "samba-dc")))
                        .withExposedPorts(88, 445)
                        .withEnv("SMB_SPN_HOST", DockerClientFactory.instance().dockerHostIpAddress())
                        .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        domainController.start();

        krb5Conf = Files.createTempFile("krb5", ".conf");
        // TCP only: the KDC's UDP port is not published
        Files.writeString(krb5Conf,
                String.join("\n", "[libdefaults]", "  default_realm = " + REALM, "  udp_preference_limit = 1", "  dns_lookup_kdc = false",
                        "  rdns = false", "[realms]", "  " + REALM + " = {",
                        "    kdc = " + domainController.getHost() + ":" + domainController.getMappedPort(88), "  }", ""));
        previousKrb5Conf = System.setProperty(KRB5_CONF, krb5Conf.toString());
        subject = logOn();
    }

    @AfterAll
    static void stopDomain() throws IOException {
        if (krb5Conf != null) {
            if (previousKrb5Conf == null) {
                System.clearProperty(KRB5_CONF);
            } else {
                System.setProperty(KRB5_CONF, previousKrb5Conf);
            }
            Files.deleteIfExists(krb5Conf);
            krb5Conf = null;
        }
        if (domainController != null) {
            domainController.stop();
            domainController = null;
        }
    }

    @Test
    @DisplayName("the domain controller refuses a password logon, so the other tests can only use a ticket")
    void passwordLogonIsRefused() throws Exception {
        final CIFSContext context = context(new Properties()).withCredentials(new NtlmPasswordAuthenticator(REALM, USER, PASSWORD));

        try (SmbFile share = new SmbFile(url(domainController.getHost(), port(), "share"), context)) {
            // STATUS_NTLM_BLOCKED
            assertEquals(0xC0000418, assertThrows(SmbException.class, share::exists).getNtStatus());
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "SMB1", "SMB202", "SMB210", "SMB300", "SMB302", "SMB311" })
    @DisplayName("a file is written and read over a signed connection")
    void signedRoundTrip(final String dialect) throws Exception {
        roundTrip(context(dialect, new Properties()), "share");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "SMB300", "SMB302", "SMB311" })
    @DisplayName("a file is written and read on a share that requires encryption")
    void encryptedRoundTrip(final String dialect) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.encryptionEnabled", "true");

        roundTrip(context(dialect, props), "share-encrypted");
    }

    /* With a ticket the key is known only once the reply that first uses it has been read, and SMB1 verifies it then. */
    @Test
    @DisplayName("the first SMB1 logon fails when the signature of its reply is wrong")
    void alteredSmb1LogonReplyIsRefused() throws Exception {
        final CIFSContext context = context("SMB1", new Properties());

        try (TcpRelay relay = TcpRelay.to(domainController.getHost(), port())) {
            final AtomicBoolean armed = new AtomicBoolean(true);
            relay.inspectMessages((fromServer, message) -> {
                // a session setup reply that reports success; its signature starts at 14
                if (fromServer && (message[0] & 0xFF) == 0xFF && message[4] == 0x73 && message[5] == 0 && message[6] == 0 && message[7] == 0
                        && message[8] == 0 && armed.compareAndSet(true, false)) {
                    message[14] ^= 1;
                }
            });
            // by name, as a ticket is for the name the client uses; the relay listens on the loopback address
            final String url = url("localhost", relay.port(), "share");

            try (SmbFile share = new SmbFile(url, context)) {
                final SmbException e = assertThrows(SmbException.class, share::exists);
                assertTrue(isSignatureFailure(e), () -> "failed for another reason: " + e);
            }
            assertFalse(armed.get(), "the reply should have been altered");

            try (SmbFile share = new SmbFile(url, context)) {
                assertTrue(share.exists(), "the logon should work when made again");
            }
        }
    }

    @Test
    @DisplayName("the JAAS authenticator logs on with a password")
    void jaasAuthenticatorWithAPassword() throws Exception {
        roundTrip(context(new Properties()).withCredentials(new JAASAuthenticator(REALM, USER, PASSWORD)), "share");
    }

    @Test
    @DisplayName("the JAAS authenticator logs on with a keytab")
    void jaasAuthenticatorWithAKeytab() throws Exception {
        final ExecResult export = domainController.execInContainer("samba-tool", "domain", "exportkeytab", "/tmp/user.keytab",
                "--principal=" + USER + "@" + REALM);
        assertEquals(0, export.getExitCode(), export.getStdout() + export.getStderr());
        final Path keytab = Files.createTempFile("jcifs-it", ".keytab");
        try {
            domainController.copyFileFromContainer("/tmp/user.keytab", keytab.toString());
            final Map<String, String> options = Map.of("useKeyTab", "true", "keyTab", keytab.toString(), "principal", USER + "@" + REALM,
                    "doNotPrompt", "true", "refreshKrb5Config", "true");

            roundTrip(context(new Properties()).withCredentials(new JAASAuthenticator(options, REALM, USER, null)), "share");
        } finally {
            Files.delete(keytab);
        }
    }

    private static boolean isSignatureFailure(final Throwable failure) {
        for (Throwable t = failure; t != null; t = t.getCause()) {
            if (String.valueOf(t.getMessage()).contains("Signature verification failed")) {
                return true;
            }
        }
        return false;
    }

    private static CIFSContext context(final String dialect, final Properties props) throws Exception {
        props.setProperty("jcifs.client.minVersion", dialect);
        props.setProperty("jcifs.client.maxVersion", dialect);
        props.setProperty("jcifs.client.signingEnforced", "true");
        return context(props).withCredentials(new Kerb5Authenticator(subject));
    }

    /*
     * Without DFS: domain DFS is not tested here, looking the realm up as a domain waits for NetBIOS in vain, and that
     * lookup logs on first and passes over a failure of it.
     */
    private static CIFSContext context(final Properties props) throws Exception {
        props.setProperty("jcifs.client.dfs.disabled", "true");
        return server().context(props);
    }

    private static void roundTrip(final CIFSContext context, final String share) throws Exception {
        final String contents = "written with a ticket";
        try (SmbFile file = new SmbFile(url(domainController.getHost(), port(), share) + "it-" + UUID.randomUUID() + ".txt", context)) {
            try (OutputStream out = file.getOutputStream()) {
                out.write(contents.getBytes(StandardCharsets.UTF_8));
            }
            try (InputStream in = file.getInputStream()) {
                assertEquals(contents, new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
            file.delete();
        }
    }

    private static int port() {
        return domainController.getMappedPort(445);
    }

    private static String url(final String host, final int port, final String share) {
        return "smb://" + host + ":" + port + "/" + share + "/";
    }

    /* A ticket-granting ticket for the test account, by way of JAAS as an application would get it. */
    private static Subject logOn() throws LoginException {
        final Configuration jaas = new Configuration() {
            @Override
            public AppConfigurationEntry[] getAppConfigurationEntry(final String name) {
                return new AppConfigurationEntry[] { new AppConfigurationEntry("com.sun.security.auth.module.Krb5LoginModule",
                        AppConfigurationEntry.LoginModuleControlFlag.REQUIRED, Map.of("refreshKrb5Config", "true")) };
            }
        };
        final LoginContext login = new LoginContext("jcifs-it", null, callbacks -> {
            for (final Callback callback : callbacks) {
                if (callback instanceof final NameCallback name) {
                    name.setName(USER + "@" + REALM);
                } else if (callback instanceof final PasswordCallback password) {
                    password.setPassword(PASSWORD.toCharArray());
                }
            }
        }, jaas);
        login.login();
        return login.getSubject();
    }
}
