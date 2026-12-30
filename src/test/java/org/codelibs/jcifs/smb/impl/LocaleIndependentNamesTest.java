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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.internal.dfs.DfsReferralDataImpl;
import org.codelibs.jcifs.smb.internal.dfs.Referral;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2GetDfsReferralResponse;
import org.codelibs.jcifs.smb.netbios.Name;
import org.codelibs.jcifs.smb.ntlmssp.NtlmFlags;
import org.codelibs.jcifs.smb.ntlmssp.Type1Message;
import org.codelibs.jcifs.smb.ntlmssp.Type2Message;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

/**
 * Names put on the wire or into hashes must not depend on the default locale: in Turkish, "i" uppercases to a dotted capital I.
 */
@ResourceLock(Resources.LOCALE)
class LocaleIndependentNamesTest {

    private Locale previous;

    @BeforeEach
    void useTurkish() {
        this.previous = Locale.getDefault();
        Locale.setDefault(Locale.forLanguageTag("tr-TR"));
    }

    @AfterEach
    void restoreLocale() {
        Locale.setDefault(this.previous);
    }

    private static CIFSContext context() throws Exception {
        return new BaseContext(new PropertyConfiguration(new Properties()));
    }

    private static boolean containsAscii(final byte[] message, final String text) {
        return new String(message, StandardCharsets.ISO_8859_1).contains(text);
    }

    @Test
    void lmv2Response() throws Exception {
        final byte[] challenge = new byte[8];

        assertArrayEquals(NtlmUtil.getLMv2Response("DOMAIN", "ALICE", "password", challenge, challenge),
                NtlmUtil.getLMv2Response("domain", "alice", "password", challenge, challenge));
    }

    @Test
    void userSessionKey() throws Exception {
        final CIFSContext context = mock(CIFSContext.class);
        final Configuration config = mock(Configuration.class);
        final SecureRandom random = mock(SecureRandom.class);
        when(context.getConfig()).thenReturn(config);
        when(config.getLanManCompatibility()).thenReturn(3);
        when(config.getRandom()).thenReturn(random);
        final byte[] lower = new byte[16];
        final byte[] upper = new byte[16];

        new NtlmPasswordAuthenticator("domain", "alice", "password").getUserSessionKey(context, new byte[8], lower, 0);
        new NtlmPasswordAuthenticator("DOMAIN", "ALICE", "password").getUserSessionKey(context, new byte[8], upper, 0);

        assertArrayEquals(upper, lower);
    }

    @Test
    void authenticatorEquality() {
        final NtlmPasswordAuthenticator lower = new NtlmPasswordAuthenticator("domain", "alice", "password");
        final NtlmPasswordAuthenticator upper = new NtlmPasswordAuthenticator("DOMAIN", "ALICE", "password");

        assertEquals(upper, lower);
        assertEquals(lower, upper);
    }

    @Test
    void oemMessageNames() throws Exception {
        final CIFSContext context = context();
        final Type1Message negotiate = new Type1Message(context, NtlmFlags.NTLMSSP_NEGOTIATE_OEM, "domain", "client");
        // the OEM names are only sent when no version is announced
        negotiate.setFlags(NtlmFlags.NTLMSSP_NEGOTIATE_OEM);
        final byte[] type1 = negotiate.toByteArray();
        final byte[] type2 =
                new Type2Message(context, NtlmFlags.NTLMSSP_NEGOTIATE_OEM | NtlmFlags.NTLMSSP_REQUEST_TARGET, new byte[8], "domain")
                        .toByteArray();

        assertTrue(containsAscii(type1, "DOMAIN"));
        assertTrue(containsAscii(type1, "CLIENT"));
        assertTrue(containsAscii(type2, "DOMAIN"));
    }

    @Test
    void shareName() throws Exception {
        final SmbSessionImpl session = mock(SmbSessionImpl.class);
        final Configuration config = mock(Configuration.class);
        when(session.acquire()).thenReturn(session);
        when(session.getConfig()).thenReturn(config);

        assertEquals("MOVIES", new SmbTreeImpl(session, "movies", null).getShare());
    }

    @Test
    void netbiosName() throws Exception {
        assertEquals("NAS-LIVING", new Name(context().getConfig(), "nas-living", 0x20, null).name);
    }

    @Test
    void dfsReferralServer() {
        final Referral referral = mock(Referral.class);
        when(referral.getRFlags()).thenReturn(Trans2GetDfsReferralResponse.FLAGS_NAME_LIST_REFERRAL);
        when(referral.getExpandedNames()).thenReturn(new String[] { "\\FILESRV" });

        assertEquals("filesrv", DfsReferralDataImpl.fromReferral(referral, "\\domain", 0, 0).getServer());
    }

    @Test
    void locatorHashCode() throws Exception {
        final CIFSContext context = context();
        try (SmbFile lower = new SmbFile("smb://127.0.0.1/share/file", context);
                SmbFile upper = new SmbFile("smb://127.0.0.1/share/FILE", context)) {
            assertEquals(upper.getLocator(), lower.getLocator());
            assertEquals(upper.getLocator().hashCode(), lower.getLocator().hashCode());
        }
    }
}
