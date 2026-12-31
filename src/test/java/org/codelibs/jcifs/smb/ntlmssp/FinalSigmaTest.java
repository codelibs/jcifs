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
package org.codelibs.jcifs.smb.ntlmssp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.impl.NtlmPasswordAuthenticator;
import org.codelibs.jcifs.smb.impl.NtlmUtil;
import org.codelibs.jcifs.smb.util.Crypto;
import org.junit.jupiter.api.Test;

/**
 * Windows leaves a Greek final sigma in a user name alone when it hashes it, Samba uppercases it.
 */
class FinalSigmaTest {

    private static final String PROPERTY = "jcifs.client.uppercaseFinalSigma";
    private static final byte[] CHALLENGE = { 1, 2, 3, 4, 5, 6, 7, 8 };
    private static final String KEPT = "u\u03c2";
    private static final String UPPERCASED = "u\u03a3";

    private static CIFSContext context(final String setting) throws Exception {
        final Properties props = new Properties();
        if (setting != null) {
            props.setProperty(PROPERTY, setting);
        }
        return new BaseContext(new PropertyConfiguration(props));
    }

    /** A challenge as it arrives on the wire, announcing the given build number */
    private static Type2Message challenge(final CIFSContext tc, final int build) throws Exception {
        final int flags = NtlmFlags.NTLMSSP_NEGOTIATE_UNICODE | NtlmFlags.NTLMSSP_REQUEST_TARGET | NtlmFlags.NTLMSSP_NEGOTIATE_VERSION;
        final byte[] wire = new Type2Message(tc, flags, CHALLENGE, "TARGET").toByteArray();
        wire[50] = (byte) build;
        wire[51] = (byte) (build >> 8);
        return new Type2Message(wire);
    }

    private static boolean answeredAs(final CIFSContext tc, final int build, final String hashedName) throws Exception {
        final Type3Message type3 = new Type3Message(tc, challenge(tc, build), null, "password", "domain", KEPT, "host", 0);
        assertEquals(KEPT, type3.getUser(), "the name itself is sent as given");

        final byte[] response = type3.getNTResponse();
        final MessageDigest hmac = Crypto.getHMACT64(NtlmUtil.nTOWFv2("domain", hashedName, "password"));
        hmac.update(CHALLENGE);
        hmac.update(response, 16, response.length - 16);
        return Arrays.equals(hmac.digest(), Arrays.copyOf(response, 16));
    }

    @Test
    void theSettingIsUnsetByDefault() throws Exception {
        assertNull(context(null).getConfig().getUppercaseFinalSigma());
        assertNull(context("").getConfig().getUppercaseFinalSigma());
        assertEquals(Boolean.TRUE, context("true").getConfig().getUppercaseFinalSigma());
        assertEquals(Boolean.FALSE, context("false").getConfig().getUppercaseFinalSigma());
    }

    @Test
    void theNameIsHashedAsTheAnsweringServerDoes() throws Exception {
        // Windows Server 2025 announces its build, Samba announces 0
        assertTrue(answeredAs(context(null), 26100, KEPT));
        assertTrue(answeredAs(context(null), 0, UPPERCASED));
    }

    @Test
    void theSettingOverridesTheServer() throws Exception {
        assertTrue(answeredAs(context("true"), 26100, UPPERCASED));
        assertTrue(answeredAs(context("false"), 0, KEPT));
    }

    @Test
    void withoutAChallengeVersionOnlyTheSettingDecides() throws Exception {
        assertLmv2HashedAs(context(null), UPPERCASED);
        assertLmv2HashedAs(context("false"), KEPT);
    }

    private static void assertLmv2HashedAs(final CIFSContext tc, final String hashedName) throws Exception {
        final byte[] response = new NtlmPasswordAuthenticator("domain", KEPT, "password").getAnsiHash(tc, CHALLENGE);
        final byte[] clientChallenge = Arrays.copyOfRange(response, 16, 24);

        assertArrayEquals(NtlmUtil.getLMv2Response("domain", hashedName, "password", CHALLENGE, clientChallenge), response);
    }
}
