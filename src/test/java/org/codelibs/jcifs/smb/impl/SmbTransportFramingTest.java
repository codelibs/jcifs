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
package org.codelibs.jcifs.smb.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.lang.reflect.Field;
import java.util.concurrent.Semaphore;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.Credentials;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndXResponse;
import org.codelibs.jcifs.smb.internal.smb2.Smb2Constants;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EchoRequest;
import org.codelibs.jcifs.smb.internal.smb2.Smb2EchoResponse;
import org.codelibs.jcifs.smb.internal.smb2.Smb2SigningDigest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteRequest;
import org.codelibs.jcifs.smb.util.Encdec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * The length the transport puts in front of a message.
 *
 * <p>
 * A direct TCP session message carries a 24 bit length (MS-SMB2 2.1). Masking it to 16 bits is invisible while every
 * message fits in 64 KiB and silently corrupts the stream the moment one does not: the server reads the wrong number
 * of bytes and every later message on the connection is parsed from the wrong offset.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SmbTransportFramingTest {

    /** A write of this much data encodes to exactly 65536 bytes: 64 header + 48 body + payload. */
    private static final int PAYLOAD_FOR_EXACTLY_64_KIB = 65536 - 64 - 48;

    @Mock
    private CIFSContext cifsContext;
    @Mock
    private Configuration configuration;
    @Mock
    private Credentials credentials;
    @Mock
    private CredentialsInternal credentialsInternal;
    @Mock
    private Address address;

    private SmbTransportImpl transport;
    private ByteArrayOutputStream written;

    @BeforeEach
    void setup() throws Exception {
        when(this.cifsContext.getConfig()).thenReturn(this.configuration);
        when(this.cifsContext.getCredentials()).thenReturn(this.credentials);
        when(this.credentials.unwrap(CredentialsInternal.class)).thenReturn(this.credentialsInternal);
        when(this.credentialsInternal.clone()).thenReturn(this.credentialsInternal);
        // Sized here rather than taken from the configuration, so this stays a test about framing even if the
        // maximum buffer size changes.
        when(this.cifsContext.getBufferCache()).thenReturn(new BufferCacheImpl(4, 131072));

        this.transport = new SmbTransportImpl(this.cifsContext, this.address, 445, null, 0, false) {
            @Override
            public boolean isDisconnected() {
                return false;
            }
        };
        this.written = new ByteArrayOutputStream();
        set("out", this.written);
        set("smb2", Boolean.TRUE);
    }

    private void set(final String name, final Object value) throws Exception {
        final Field field = SmbTransportImpl.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(this.transport, value);
    }

    @Test
    @DisplayName("a message of exactly 64 KiB is framed with its real length")
    void framesSixtyFourKibibytesWithoutTruncating() throws Exception {
        final Smb2WriteRequest request = new Smb2WriteRequest(this.configuration, new byte[16]);
        request.setData(new byte[PAYLOAD_FOR_EXACTLY_64_KIB], 0, PAYLOAD_FOR_EXACTLY_64_KIB);

        this.transport.doSend(request);

        final byte[] frame = this.written.toByteArray();
        final int length = (frame[1] & 0xFF) << 16 | (frame[2] & 0xFF) << 8 | frame[3] & 0xFF;
        assertEquals(0, frame[0], "a session message starts with a zero type byte");
        assertEquals(65536, length, "the session message length is 24 bits wide, so 65536 must survive it intact");
    }

    private static byte[] frame(final int size, final int mid, final boolean smb2) {
        final byte[] frame = new byte[size + 4];
        Encdec.enc_uint32be(size, frame, 0);
        frame[4] = (byte) (smb2 ? 0xFE : 0xFF);
        frame[5] = 'S';
        frame[6] = 'M';
        frame[7] = 'B';
        if (smb2) {
            Encdec.enc_uint64le(mid, frame, 28);
        } else {
            Encdec.enc_uint16le((short) mid, frame, 34);
        }
        return frame;
    }

    @ParameterizedTest
    @CsvSource({ "65536, 65536, true", "1048656, 4096, true", "65537, 0, true", "1024, 7, false" })
    void skippingConsumesOnlyOneFrame(final int size, final int skipLimit, final boolean smb2) throws Exception {
        set("smb2", smb2);
        this.written.write(frame(size, 10, smb2));
        this.written.write(frame(80, 11, smb2));
        final ByteArrayInputStream input = new ByteArrayInputStream(this.written.toByteArray()) {
            @Override
            public long skip(final long count) {
                return super.skip(Math.min(count, skipLimit));
            }
        };
        set("in", input);
        assertEquals(10L, this.transport.peekKey());
        this.transport.doSkip(10L);
        assertEquals(84, input.available());
        assertEquals(11L, this.transport.peekKey());
    }

    private Semaphore permits() throws Exception {
        final Field credits = SmbTransportImpl.class.getDeclaredField("credits");
        credits.setAccessible(true);
        final Semaphore permits = (Semaphore) credits.get(this.transport);
        permits.drainPermits();
        return permits;
    }

    private Smb2EchoResponse stopWaiting(final int mid) {
        final Smb2EchoResponse response = new Smb2EchoResponse(this.configuration);
        response.setMid(mid);
        this.transport.unregisterResponse(new Smb2EchoRequest(this.configuration), response);
        return response;
    }

    private void skip(final byte[] frame) throws Exception {
        set("in", new ByteArrayInputStream(frame));
        this.transport.doSkip(this.transport.peekKey());
    }

    @Test
    void discardedReplyMustStillBeSignedWhenRequired() throws Exception {
        final Semaphore permits = permits();
        final Smb2EchoResponse response = new Smb2EchoResponse(this.configuration);
        response.setMid(10);
        final Smb2SigningDigest digest = new Smb2SigningDigest(new byte[16], Smb2Constants.SMB2_DIALECT_0210, null);
        response.setDigest(digest);
        this.transport.unregisterResponse(new Smb2EchoRequest(this.configuration), response);
        final byte[] reply = frame(80, 10, true);
        Encdec.enc_uint16le((short) 4, reply, 4 + 14);
        assertThrows(IOException.class, () -> skip(reply));
        assertEquals(0, permits.availablePermits());
        digest.sign(reply, 4, 80, null, null);
        skip(reply);
        assertEquals(4, permits.availablePermits());
    }

    @Test
    void cleartextReplyCannotGrantCreditsForEncryptedRequest() throws Exception {
        final Semaphore permits = permits();
        final Smb2EchoResponse response = new Smb2EchoResponse(this.configuration);
        response.setMid(10);
        response.setEncryptedReplyRequired(true);
        this.transport.unregisterResponse(new Smb2EchoRequest(this.configuration), response);
        final byte[] reply = frame(80, 10, true);
        Encdec.enc_uint16le((short) 4, reply, 4 + 14);
        assertThrows(IOException.class, () -> skip(reply));
        assertEquals(0, permits.availablePermits());
    }

    @Test
    void lateCompoundReturnsEachGrantOnce() throws Exception {
        final Semaphore permits = permits();
        stopWaiting(10);
        stopWaiting(11);
        final byte[] compound = frame(152, 10, true);
        Encdec.enc_uint16le((short) 0x8001, compound, 4 + 14);
        Encdec.enc_uint32le(72, compound, 4 + 20);
        System.arraycopy(frame(80, 11, true), 4, compound, 4 + 72, 80);
        Encdec.enc_uint16le((short) 3, compound, 4 + 72 + 14);
        skip(compound);
        assertEquals(0x8001 + 3, permits.availablePermits());
        skip(compound);
        assertEquals(0x8001 + 3, permits.availablePermits());
    }

    @Test
    void inFlightReplyAndDuplicateReturnOneGrant() throws Exception {
        final Semaphore permits = permits();
        final Smb2EchoResponse response = stopWaiting(10);
        response.setCredit(4);
        this.transport.responseReceived(response);
        assertEquals(4, permits.availablePermits());
        final byte[] duplicate = frame(80, 10, true);
        Encdec.enc_uint16le((short) 4, duplicate, 4 + 14);
        skip(duplicate);
        assertEquals(4, permits.availablePermits());
    }

    @Test
    void interimGrantSurvivesFinalReplyBeforeWaiterWakes() throws Exception {
        final Semaphore permits = permits();
        final Smb2EchoResponse response = new Smb2EchoResponse(this.configuration);
        final byte[] pending = frame(72, 10, true);
        Encdec.enc_uint32le(NtStatus.NT_STATUS_PENDING, pending, 4 + 8);
        Encdec.enc_uint16le((short) 5, pending, 4 + 14);
        Encdec.enc_uint32le(3, pending, 4 + 16); // server to client, async
        Encdec.enc_uint64le(42, pending, 4 + 32);
        pending[4 + 64] = 9; // error response structure size
        response.decode(pending, 4);
        this.transport.responseReceived(response);
        assertEquals(5, permits.availablePermits());

        final byte[] complete = frame(68, 10, true);
        Encdec.enc_uint32le(3, complete, 4 + 16);
        Encdec.enc_uint64le(42, complete, 4 + 32);
        complete[4 + 64] = 4;
        response.decode(complete, 4);
        this.transport.responseReceived(response);
        this.transport.unregisterResponse(new Smb2EchoRequest(this.configuration), response);
        assertEquals(5, permits.availablePermits());
    }

    @Test
    void lateSmb1ReadReturnsOnePermit() throws Exception {
        final Semaphore permits = permits();
        set("smb2", false);
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(this.configuration);
        response.setMid(10);
        this.transport.unregisterResponse(new SmbComReadAndX(this.configuration), response);
        skip(frame(80, 10, false));
        skip(frame(80, 10, false));
        assertEquals(1, permits.availablePermits());
    }

    @Test
    void invalidNextCommandCannotSkipIntoTheNextFrame() throws Exception {
        final Semaphore permits = permits();
        stopWaiting(10);
        final byte[] invalid = frame(80, 10, true);
        Encdec.enc_uint32le(72, invalid, 4 + 20);
        assertThrows(IOException.class, () -> skip(invalid));
        assertEquals(0, permits.availablePermits());
    }

    @Test
    void truncatedSkippedReplyFails() throws Exception {
        set("in", new ByteArrayInputStream(frame(65536, 10, true), 0, 100));
        assertEquals(10L, this.transport.peekKey());
        assertThrows(EOFException.class, () -> this.transport.doSkip(10L));
    }
}
