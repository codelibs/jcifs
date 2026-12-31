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
package org.codelibs.jcifs.smb.util;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.Arrays;

import org.codelibs.jcifs.smb.impl.NtlmUtil;
import org.codelibs.jcifs.smb1.NtlmPasswordAuthentication;
import org.junit.jupiter.api.Test;

class SmbUpcaseTest {

    @Test
    void ordinaryLettersAreUppercased() {
        assertEquals("ALICE \u00c9\u0178\u0391", SmbUpcase.toUpperCase("alice \u00e9\u00ff\u03b1"));
    }

    @Test
    void charactersTheServerLeavesAloneAreKept() {
        // sharp s, dotless i, micro sign, long s, ligature fi, and a surrogate pair
        final String kept = "\u00df\u0131\u00b5\u017f\ufb01\ud801\udc28";

        assertEquals(kept, SmbUpcase.toUpperCase(kept));
    }

    @Test
    void finalSigmaIsUppercasedForSamba() {
        assertEquals("\u03a3", SmbUpcase.toUpperCase("\u03c2"));
    }

    @Test
    void passwordResponsesKeepTheSharpS() {
        assertFalse(Arrays.equals(NtlmUtil.nTOWFv2("domain", "wei\u00df", "password"), NtlmUtil.nTOWFv2("domain", "weiss", "password")));
        assertArrayEquals(NtlmUtil.nTOWFv2("domain", "WEI\u00df", "password"), NtlmUtil.nTOWFv2("domain", "wei\u00df", "password"));
        assertFalse(Arrays.equals(NtlmPasswordAuthentication.nTOWFv2("domain", "wei\u00df", "password"),
                NtlmPasswordAuthentication.nTOWFv2("domain", "weiss", "password")));
    }
}
