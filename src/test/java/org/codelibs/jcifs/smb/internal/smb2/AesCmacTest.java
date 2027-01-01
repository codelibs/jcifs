/*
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */
package org.codelibs.jcifs.smb.internal.smb2;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;

import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class AesCmacTest {

    /** The key and message of the examples in RFC 4493 section 4. */
    private static final byte[] KEY = HexFormat.of().parseHex("2b7e151628aed2a6abf7158809cf4f3c");
    private static final byte[] MESSAGE = HexFormat.of()
            .parseHex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                    + "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");

    private static Mac keyed(final byte[] key) throws Exception {
        final Mac mac = AesCmac.newMac();
        mac.init(new SecretKeySpec(key, "AES"));
        return mac;
    }

    @ParameterizedTest
    @CsvSource({ "0,bb1d6929e95937287fa37d129b756746", "16,070a16b46b4d4144f79bdd9dd04a287c", "40,dfa66747de9ae63030ca32611497c827",
            "64,51f0bebf7e3b9d92fc49741779363cfe" })
    @DisplayName("matches the examples of RFC 4493")
    void matchesTheRfcExamples(final int length, final String expected) throws Exception {
        final Mac mac = keyed(KEY);
        mac.update(MESSAGE, 0, length);

        assertArrayEquals(HexFormat.of().parseHex(expected), mac.doFinal());
    }

    @Test
    @DisplayName("matches another implementation for any length, however the message is handed over")
    void matchesBouncyCastle() throws Exception {
        final Random random = new Random(4493);
        final byte[] key = new byte[16];
        random.nextBytes(key);
        final Mac expected = Mac.getInstance("AESCMAC", new BouncyCastleProvider());
        expected.init(new SecretKeySpec(key, "AES"));
        final Mac mac = keyed(key);

        // the same two instances throughout, so that each result shows the one before left nothing behind
        for (final int length : new int[] { 0, 1, 15, 16, 17, 31, 32, 33, 64, 4095, 4096, 4097, 4112, 100_000, 7 }) {
            final byte[] data = new byte[length + 8];
            random.nextBytes(data);
            final byte[] reference = expected.doFinal(Arrays.copyOfRange(data, 3, 3 + length));

            mac.update(data, 3, length);
            assertArrayEquals(reference, mac.doFinal(), "whole, " + length);

            for (int from = 0; from < length;) {
                final int piece = Math.min(length - from, random.nextInt(40));
                if (piece == 1) {
                    mac.update(data[3 + from]);
                } else {
                    mac.update(data, 3 + from, piece);
                }
                from += piece;
            }
            assertArrayEquals(reference, mac.doFinal(), "in pieces, " + length);
        }
    }

    @ParameterizedTest
    @CsvSource({ "768", "770", "785" })
    @DisplayName("an SMB3 session signs a message with the CMAC of its signing key")
    void sessionSignsWithCmac(final int dialect) throws Exception {
        final byte[] sessionKey = Arrays.copyOf(KEY, KEY.length);
        final byte[] preauthHash = new byte[64];
        final byte[] message = Arrays.copyOf(MESSAGE, 64 + 37);
        new Smb2SigningDigest(sessionKey, dialect, preauthHash).sign(message, 0, message.length, null, null);

        // what the server computes: over the message as sent, with the signature field zeroed
        final byte[] unsigned = message.clone();
        Arrays.fill(unsigned, 48, 64, (byte) 0);
        final Mac reference = Mac.getInstance("AESCMAC", new BouncyCastleProvider());
        reference.init(new SecretKeySpec(Smb3KeyDerivation.deriveSigningKey(dialect, sessionKey,
                dialect == Smb2Constants.SMB2_DIALECT_0311 ? preauthHash : new byte[0]), "AES"));
        assertArrayEquals(reference.doFinal(unsigned), Arrays.copyOfRange(message, 48, 64));
    }

    @Test
    @DisplayName("AES-GMAC matches another implementation, also for a nonce used a second time")
    void gmacMatchesBouncyCastle() throws Exception {
        final Random random = new Random(4543);
        final byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        final Mac expected = Mac.getInstance("AES-GMAC", new BouncyCastleProvider());

        for (final int length : new int[] { 0, 1, 16, 64, 101, 4096, 100_000 }) {
            final byte[] data = new byte[length];
            random.nextBytes(data);
            nonce[0]++;
            expected.init(new SecretKeySpec(KEY, "AES"), new IvParameterSpec(nonce));
            final byte[] reference = expected.doFinal(data);

            // verifying recomputes the tag that signing made, with the same nonce
            for (int time = 0; time < 2; time++) {
                final Mac mac = AesGmac.newMac();
                mac.init(new SecretKeySpec(KEY, "HMAC"), new IvParameterSpec(nonce));
                mac.update(data, 0, length / 2);
                mac.update(data, length / 2, length - length / 2);
                assertArrayEquals(reference, mac.doFinal(), length + ", time " + time);
            }
        }
    }

    @Test
    @DisplayName("reset forgets what was fed in")
    void resetForgetsTheMessage() throws Exception {
        final Mac mac = keyed(KEY);
        mac.update(MESSAGE);
        mac.reset();
        mac.update(MESSAGE, 0, 16);

        assertArrayEquals(HexFormat.of().parseHex("070a16b46b4d4144f79bdd9dd04a287c"), mac.doFinal());
    }
}
