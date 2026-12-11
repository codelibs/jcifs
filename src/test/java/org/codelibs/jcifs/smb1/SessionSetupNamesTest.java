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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Credentials an SMB1 session setup refuses to send.
 */
class SessionSetupNamesTest {

    private static NtlmPasswordAuthentication external(final String user, final int length) {
        return new NtlmPasswordAuthentication("DOMAIN", user, new byte[8], new byte[length], new byte[length]);
    }

    private static void setup(final boolean encrypted, final NtlmPasswordAuthentication credentials) throws SmbException {
        final SmbSession session = mock(SmbSession.class);
        session.transport = mock(SmbTransport.class);
        session.transport.server = session.transport.new ServerData();
        session.transport.server.security = ServerMessageBlock.SECURITY_USER;
        session.transport.server.encryptedPasswords = encrypted;
        session.transport.server.encryptionKey = new byte[8];
        new SmbComSessionSetupAndX(session, null, credentials);
    }

    @ParameterizedTest
    @ValueSource(strings = { "\u0000", "\u0000alice", "alice\u0000x" })
    void namesWithNulAreRefused(final String user) {
        assertThrows(SmbException.class, () -> setup(true, new NtlmPasswordAuthentication("DOMAIN", user, "secret")));
        assertThrows(SmbException.class, () -> setup(true, external(user, 24)));
    }

    @Test
    void externalHashesNeedAName() {
        assertThrows(SmbException.class, () -> setup(true, external("", 24)));
    }

    @Test
    void namedUsersAndAnonymousAreSent() {
        assertDoesNotThrow(() -> setup(true, external("alice", 24)));
        assertDoesNotThrow(() -> setup(true, NtlmPasswordAuthentication.ANONYMOUS));
    }

    @Test
    void emptyResponsesAreACheckedFailure() {
        assertThrows(SmbException.class, () -> setup(true, external("alice", 0)));
    }

    @Test
    void disabledPlainTextIsACheckedFailure() {
        assertThrows(SmbException.class, () -> setup(false, new NtlmPasswordAuthentication("DOMAIN", "alice", "secret")));
    }
}
