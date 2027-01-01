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
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-GMAC (RFC 4543) as the platform's AES-GCM over nothing but additional authenticated data, whose processor
 * instructions verify a large reply many times faster than an implementation in Java. One instance authenticates one
 * message: the nonce is given at initialisation.
 */
final class AesGmac extends MacSpi {

    private static final int TAG_LENGTH = 16;

    private Cipher gcm;

    /**
     * @return an AES-GMAC that has yet to be initialised with a key and a nonce
     */
    static Mac newMac() {
        return new Mac(new AesGmac(), null, "AES-GMAC") {
        };
    }

    @Override
    protected int engineGetMacLength() {
        return TAG_LENGTH;
    }

    @Override
    protected void engineInit(final Key key, final AlgorithmParameterSpec params)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        if (!(params instanceof final IvParameterSpec nonce)) {
            throw new InvalidAlgorithmParameterException("AES-GMAC needs a nonce");
        }
        try {
            this.gcm = Cipher.getInstance("AES/GCM/NoPadding");
            this.gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key.getEncoded(), "AES"),
                    new GCMParameterSpec(TAG_LENGTH * 8, nonce.getIV()));
        } catch (final InvalidKeyException | InvalidAlgorithmParameterException e) {
            throw e;
        } catch (final GeneralSecurityException e) {
            throw new ProviderException("AES-GCM is not available", e);
        }
    }

    @Override
    protected void engineUpdate(final byte input) {
        this.gcm.updateAAD(new byte[] { input });
    }

    @Override
    protected void engineUpdate(final byte[] input, final int offset, final int length) {
        this.gcm.updateAAD(input, offset, length);
    }

    @Override
    protected byte[] engineDoFinal() {
        try {
            return this.gcm.doFinal();
        } catch (final GeneralSecurityException e) {
            throw new ProviderException("AES-GCM failed", e);
        }
    }

    @Override
    protected void engineReset() {
        // one message for each initialisation, so there is nothing to go back to
    }
}
