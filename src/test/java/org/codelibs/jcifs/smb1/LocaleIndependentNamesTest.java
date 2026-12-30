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
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

import org.codelibs.jcifs.smb1.util.MimeMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

/**
 * The legacy client's counterpart of the locale independence checks.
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

    @Test
    void passwordResponses() {
        final byte[] challenge = new byte[8];

        assertArrayEquals(NtlmPasswordAuthentication.getPreNTLMResponse("PII", challenge),
                NtlmPasswordAuthentication.getPreNTLMResponse("pii", challenge));
        assertArrayEquals(NtlmPasswordAuthentication.getLMv2Response("DOMAIN", "ALICE", "password", challenge, challenge),
                NtlmPasswordAuthentication.getLMv2Response("domain", "alice", "password", challenge, challenge));
        assertArrayEquals(NtlmPasswordAuthentication.nTOWFv2("domain", "ALICE", "password"),
                NtlmPasswordAuthentication.nTOWFv2("domain", "alice", "password"));
    }

    @Test
    void credentialEquality() {
        final NtlmPasswordAuthentication lower = new NtlmPasswordAuthentication("domain", "alice", "password");
        final NtlmPasswordAuthentication upper = new NtlmPasswordAuthentication("DOMAIN", "ALICE", "password");

        assertEquals(upper, lower);
        assertEquals(lower, upper);
        assertEquals(upper.hashCode(), lower.hashCode());
    }

    @Test
    void sessionSetupDomain() throws Exception {
        final SmbSession session = mock(SmbSession.class);
        session.transport = mock(SmbTransport.class);
        session.transport.server = session.transport.new ServerData();
        session.transport.server.security = ServerMessageBlock.SECURITY_USER;
        session.transport.server.encryptedPasswords = true;
        session.transport.server.encryptionKey = new byte[8];
        final byte[] bytes = new byte[512];

        new SmbComSessionSetupAndX(session, null, new NtlmPasswordAuthentication("domain", "bob", "password")).writeBytesWireFormat(bytes,
                0);

        assertTrue(new String(bytes, StandardCharsets.ISO_8859_1).contains("DOMAIN"));
    }

    @Test
    void shareName() {
        assertEquals("MOVIES", new SmbTree(mock(SmbSession.class), "movies", null).share);
    }

    @Test
    void mimeType() throws Exception {
        final MimeMap map = new MimeMap();

        assertEquals(map.getMimeType("gif"), map.getMimeType("GIF"));
    }
}
