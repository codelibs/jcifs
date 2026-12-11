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

package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.context.BaseContext;
import org.codelibs.jcifs.smb.ntlmssp.Type2Message;
import org.junit.jupiter.api.Test;

/**
 * Credentials built from externally supplied hashes, as used by NTLM HTTP authentication.
 */
@SuppressWarnings("deprecation")
class NtlmExternalHashesTest {

    private static NtlmPasswordAuthentication external() {
        return new NtlmPasswordAuthentication("DOMAIN", "alice", new byte[8], new byte[] { 1 }, new byte[] { 2 });
    }

    @Test
    void cloneKeepsTheIdentity() {
        final NtlmPasswordAuthentication cloned = external().clone();

        assertEquals("alice", cloned.getUsername());
        assertEquals("DOMAIN", cloned.getUserDomain());
        assertEquals(external(), cloned);
    }

    @Test
    void neverEqualToPasswordCredentials() {
        final NtlmPasswordAuthenticator plain = new NtlmPasswordAuthenticator("DOMAIN", "alice", "");

        assertNotEquals(external(), plain);
        assertNotEquals(plain, external());
    }

    @Test
    void rejectedByNtlmssp() throws Exception {
        final CIFSContext context = new BaseContext(new PropertyConfiguration(new java.util.Properties()));
        final NtlmContext ntlm = new NtlmContext(context, external(), false);
        final byte[] type1 = ntlm.initSecContext(new byte[0], 0, 0);
        final byte[] type2 =
                new Type2Message(context, new org.codelibs.jcifs.smb.ntlmssp.Type1Message(type1), new byte[8], null).toByteArray();

        assertThrows(SmbAuthException.class, () -> ntlm.initSecContext(type2, 0, type2.length));
    }

    @Test
    void equalOnlyWithTheSameHashes() {
        final NtlmPasswordAuthentication other =
                new NtlmPasswordAuthentication("DOMAIN", "alice", new byte[8], new byte[] { 1 }, new byte[] { 3 });
        final NtlmPasswordAuthentication password = new NtlmPasswordAuthentication((CIFSContext) null, "DOMAIN", "alice", "");

        assertEquals(external(), external());
        assertNotEquals(external(), other);
        assertNotEquals(external(), password);
        assertNotEquals(password, external());
        assertNotEquals(new NtlmPasswordAuthenticator("DOMAIN", "bob", ""), external());
    }

    @Test
    void passwordCredentialsKeepTheirEquality() {
        final NtlmPasswordAuthentication alice = new NtlmPasswordAuthentication((CIFSContext) null, "DOMAIN", "alice", "secret");

        assertEquals(alice, new NtlmPasswordAuthentication((CIFSContext) null, "DOMAIN", "alice", "secret"));
        assertEquals(alice, alice.clone());
        assertEquals(alice, new NtlmPasswordAuthenticator("DOMAIN", "alice", "secret"));
        assertNotEquals(alice, new NtlmPasswordAuthentication((CIFSContext) null, "DOMAIN", "bob", "secret"));
        assertNotEquals(alice, "alice");
    }
}
