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
package org.codelibs.jcifs.smb.internal.smb1.com;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.impl.NtlmPasswordAuthentication;
import org.codelibs.jcifs.smb.impl.NtlmPasswordAuthenticator;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Credentials an SMB1 session setup refuses to send.
 */
@SuppressWarnings("deprecation")
class SmbComSessionSetupNamesTest {

    private static CIFSContext context(final boolean disablePlainText) throws Exception {
        final Properties p = new Properties();
        p.setProperty("jcifs.client.disablePlainTextPasswords", Boolean.toString(disablePlainText));
        p.setProperty("jcifs.lmCompatibility", "0");
        return new BaseContext(new PropertyConfiguration(p));
    }

    private static NtlmPasswordAuthentication external(final String user, final int length) {
        return new NtlmPasswordAuthentication("DOMAIN", user, new byte[8], new byte[length], new byte[length]);
    }

    private static SmbComSessionSetupAndX setup(final CIFSContext context, final boolean encrypted, final Object credentials)
            throws Exception {
        final SmbComNegotiateResponse negotiated = mock(SmbComNegotiateResponse.class);
        final ServerData server = new ServerData();
        server.security = SmbConstants.SECURITY_USER;
        server.encryptedPasswords = encrypted;
        server.encryptionKey = new byte[8];
        when(negotiated.getServerData()).thenReturn(server);
        return new SmbComSessionSetupAndX(context, negotiated, null, credentials);
    }

    @ParameterizedTest
    @ValueSource(strings = { "\u0000", "\u0000alice", "alice\u0000x" })
    void namesWithNulAreRefused(final String user) throws Exception {
        final CIFSContext context = context(true);

        assertThrows(SmbException.class, () -> setup(context, true, new NtlmPasswordAuthenticator("DOMAIN", user, "secret")));
        assertThrows(SmbException.class, () -> setup(context, true, external(user, 24)));
    }

    @Test
    void externalHashesNeedAName() throws Exception {
        final CIFSContext context = context(true);

        assertThrows(SmbException.class, () -> setup(context, true, external("", 24)));
    }

    @Test
    void namedUsersAreSent() throws Exception {
        final CIFSContext context = context(true);

        assertDoesNotThrow(() -> setup(context, true, external("alice", 24)));
        assertDoesNotThrow(() -> setup(context, true, new NtlmPasswordAuthenticator("DOMAIN", "alice", "secret")));
        assertDoesNotThrow(() -> setup(context, true, new NtlmPasswordAuthenticator()));
    }

    @Test
    void emptyResponsesAreACheckedFailure() throws Exception {
        final CIFSContext context = context(true);

        assertThrows(SmbException.class, () -> setup(context, true, external("alice", 0)));
    }

    @Test
    void disabledPlainTextIsACheckedFailure() throws Exception {
        final CIFSContext context = context(true);

        assertThrows(SmbException.class, () -> setup(context, false, new NtlmPasswordAuthenticator("DOMAIN", "alice", "secret")));
    }

    @Test
    void externalHashesAreNeverSentAsPlainText() throws Exception {
        final CIFSContext context = context(false);

        assertThrows(SmbException.class, () -> setup(context, false, external("alice", 24)));
    }

    @Test
    void passwordsStillGoAsPlainTextWhenAllowed() throws Exception {
        final CIFSContext context = context(false);

        assertDoesNotThrow(() -> setup(context, false, new NtlmPasswordAuthenticator("DOMAIN", "alice", "secret")));
        assertDoesNotThrow(() -> setup(context, false, new NtlmPasswordAuthentication(context, "DOMAIN", "alice", "secret")));
    }

    @Test
    @ResourceLock(Resources.LOCALE)
    void domainIsUppercasedWhateverTheDefaultLocale() throws Exception {
        final Locale previous = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            final byte[] bytes = new byte[512];
            setup(context(true), true, new NtlmPasswordAuthenticator("domain", "bob", "secret")).writeBytesWireFormat(bytes, 0);

            assertTrue(new String(bytes, StandardCharsets.ISO_8859_1).contains("DOMAIN"));
        } finally {
            Locale.setDefault(previous);
        }
    }
}
