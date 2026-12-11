/* org.codelibs.jcifs.smb smb client library in Java
 * Copyright (C) 2008  "Michael B. Allen" <jcifs at samba dot org>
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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Names accepted from NTLM HTTP clients.
 */
@SuppressWarnings("deprecation")
class NtlmSspNamedUserTest {

    @ParameterizedTest
    @ValueSource(strings = { "alice", "alice@example.com", "alice smith", "alice$" })
    void acceptsUserNames(final String user) {
        assertTrue(NtlmSsp.isNamedUser("DOMAIN", user));
    }

    @ParameterizedTest
    @ValueSource(strings = { "", " ", "guest", "GUEST", " guest ", "\u0000", "\u0000alice", "alice\u0000", "\u0001", "\\", "\\alice",
            "a\\b", "/alice", "@alice", "alice@" })
    void refusesEverythingElse(final String user) {
        assertFalse(NtlmSsp.isNamedUser("DOMAIN", user));
    }

    @ParameterizedTest
    @ValueSource(strings = { "\u0000", "DOMAIN\u0000x" })
    void refusesControlCharactersInTheDomain(final String domain) {
        assertFalse(NtlmSsp.isNamedUser(domain, "alice"));
    }

    @Test
    void aDomainIsOptionalButAUserIsNot() {
        assertTrue(NtlmSsp.isNamedUser(null, "alice"));
        assertFalse(NtlmSsp.isNamedUser("DOMAIN", null));
    }
}
