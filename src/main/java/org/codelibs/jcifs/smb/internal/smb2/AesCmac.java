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

import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.ProviderException;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.MacSpi;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-CMAC (RFC 4493) on top of the platform's AES-CBC.
 *
 * <p>
 * Every signed SMB3 message goes through this, a read or write reply with all of its data, so it decides how fast a
 * signed transfer can be. The platform's AES uses the processor's AES instructions, which an implementation of the
 * block cipher in Java does not.
 * </p>
 */
final class AesCmac extends MacSpi {

    private static final int BLOCK_LENGTH = 16;

    /** The polynomial that reduces a doubled block (RFC 4493 section 2.3). */
    private static final int REDUCTION = 0x87;

    /** How much of a message is encrypted at a time. Only the chaining value matters, so the output is discarded. */
    private static final int CHUNK_LENGTH = 4096;

    private final byte[] wholeBlockKey = new byte[BLOCK_LENGTH];
    private final byte[] paddedBlockKey = new byte[BLOCK_LENGTH];

    /** The end of the message so far: the last block takes a subkey, so it is not encrypted until more follows. */
    private final byte[] held = new byte[BLOCK_LENGTH];
    private final byte[] discarded = new byte[CHUNK_LENGTH];
    private int heldLength;
    private Cipher cbc;

    /**
     * @return an AES-CMAC that has yet to be initialised with a key
     */
    static Mac newMac() {
        return new Mac(new AesCmac(), null, "AESCMAC") {
        };
    }

    @Override
    protected int engineGetMacLength() {
        return BLOCK_LENGTH;
    }

    @Override
    protected void engineInit(final Key key, final AlgorithmParameterSpec params)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        try {
            // CBC from a zero vector is how RFC 4493 defines the MAC: nothing it produces but the tag is used
            this.cbc = Cipher.getInstance("AES/CBC/NoPadding");
            // a session names its key after the MAC it was once for, and the platform's AES goes by that name
            this.cbc.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key.getEncoded(), "AES"), new IvParameterSpec(new byte[BLOCK_LENGTH]));
            // doFinal leaves the cipher as it was initialised, ready for the first message
            doubled(this.cbc.doFinal(new byte[BLOCK_LENGTH]), this.wholeBlockKey);
        } catch (final InvalidKeyException e) {
            throw e;
        } catch (final GeneralSecurityException e) {
            throw new ProviderException("AES-CBC is not available", e);
        }
        doubled(this.wholeBlockKey, this.paddedBlockKey);
        this.heldLength = 0;
    }

    private static void doubled(final byte[] block, final byte[] result) {
        final int carry = (block[0] & 0x80) >>> 7;
        for (int i = 0; i < BLOCK_LENGTH - 1; i++) {
            result[i] = (byte) (block[i] << 1 | (block[i + 1] & 0xFF) >>> 7);
        }
        result[BLOCK_LENGTH - 1] = (byte) (block[BLOCK_LENGTH - 1] << 1 ^ REDUCTION & -carry);
    }

    @Override
    protected void engineUpdate(final byte input) {
        engineUpdate(new byte[] { input }, 0, 1);
    }

    @Override
    protected void engineUpdate(final byte[] input, final int offset, final int length) {
        int from = offset;
        int left = length;
        while (left > 0) {
            if (this.heldLength == BLOCK_LENGTH) {
                encrypt(this.held, 0, BLOCK_LENGTH);
                this.heldLength = 0;
            }
            if (this.heldLength == 0 && left > BLOCK_LENGTH) {
                // all whole blocks that cannot be the last one
                final int bulk = Math.min((left - 1) / BLOCK_LENGTH * BLOCK_LENGTH, CHUNK_LENGTH);
                encrypt(input, from, bulk);
                from += bulk;
                left -= bulk;
                continue;
            }
            final int taken = Math.min(BLOCK_LENGTH - this.heldLength, left);
            System.arraycopy(input, from, this.held, this.heldLength, taken);
            this.heldLength += taken;
            from += taken;
            left -= taken;
        }
    }

    private void encrypt(final byte[] input, final int offset, final int length) {
        try {
            this.cbc.update(input, offset, length, this.discarded);
        } catch (final GeneralSecurityException e) {
            throw new ProviderException("AES-CBC failed", e);
        }
    }

    @Override
    protected byte[] engineDoFinal() {
        final byte[] subkey;
        if (this.heldLength == BLOCK_LENGTH) {
            subkey = this.wholeBlockKey;
        } else {
            subkey = this.paddedBlockKey;
            this.held[this.heldLength] = (byte) 0x80;
            for (int i = this.heldLength + 1; i < BLOCK_LENGTH; i++) {
                this.held[i] = 0;
            }
        }
        for (int i = 0; i < BLOCK_LENGTH; i++) {
            this.held[i] ^= subkey[i];
        }
        this.heldLength = 0;
        return finish(this.held);
    }

    @Override
    protected void engineReset() {
        this.heldLength = 0;
        if (this.cbc != null) {
            finish(new byte[0]);
        }
    }

    private byte[] finish(final byte[] last) {
        try {
            return this.cbc.doFinal(last);
        } catch (final GeneralSecurityException e) {
            throw new ProviderException("AES-CBC failed", e);
        }
    }
}
