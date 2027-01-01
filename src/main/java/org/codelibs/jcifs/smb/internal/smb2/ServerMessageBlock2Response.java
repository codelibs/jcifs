/*
 * © 2017 AgNO3 Gmbh & Co. KG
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
package org.codelibs.jcifs.smb.internal.smb2;

import java.util.Arrays;

import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.impl.NtStatus;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlockResponse;
import org.codelibs.jcifs.smb.internal.SMBProtocolDecodingException;

/**
 * Base class for SMB2/SMB3 response messages.
 *
 * This abstract class provides common functionality for handling
 * response messages in the SMB2/SMB3 protocol.
 *
 * @author mbechler
 */
public abstract class ServerMessageBlock2Response extends ServerMessageBlock2 implements CommonServerMessageBlockResponse {

    private static final int STATUS_USER_SESSION_DELETED = 0xC0000203;
    private static final int STATUS_FILE_CLOSED = 0xC0000128;
    private static final int SIGNATURE_OFFSET = 48;

    private byte[] requestSignature;
    private boolean received;
    /** Set once the caller has stopped waiting, from when the arrays it handed in are its own again. */
    private volatile boolean abandoned;
    private boolean error;
    private Long expiration;

    private boolean verifyFailed;
    private Exception exception;
    private boolean asyncHandled;
    private boolean encryptedReplyRequired;

    /**
     * Constructor for SMB2 response with configuration and command.
     *
     * @param config the configuration object
     * @param command the SMB2 command code
     */
    public ServerMessageBlock2Response(final Configuration config, final int command) {
        super(config, command);
    }

    /**
     * Constructor for SMB2 response with configuration.
     *
     * @param config the configuration object
     */
    public ServerMessageBlock2Response(final Configuration config) {
        super(config);
    }

    /**
     * Whether this response must arrive inside a TRANSFORM_HEADER.
     *
     * <p>
     * A server encrypts the reply to a request it received encrypted. An encrypted request is not signed, so a reply
     * that arrives in the clear is not authenticated by anything: accepting it would let anyone on the path answer
     * in the server's place.
     * </p>
     *
     * @return true if a reply in the clear must be refused
     */
    public boolean isEncryptedReplyRequired() {
        return this.encryptedReplyRequired;
    }

    /**
     * Marks that the request this response answers was sent encrypted, so the reply must be too.
     *
     * @param encryptedReplyRequired
     *            whether a reply in the clear must be refused
     */
    public void setEncryptedReplyRequired(final boolean encryptedReplyRequired) {
        this.encryptedReplyRequired = encryptedReplyRequired;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.CommonServerMessageBlockResponse#getNextResponse()
     */
    @Override
    public CommonServerMessageBlockResponse getNextResponse() {
        return (CommonServerMessageBlockResponse) getNext();
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.CommonServerMessageBlockResponse#prepare(org.codelibs.jcifs.smb.internal.CommonServerMessageBlockRequest)
     */
    @Override
    public void prepare(final CommonServerMessageBlockRequest next) {
        final CommonServerMessageBlockResponse n = getNextResponse();
        if (n != null) {
            n.prepare(next);
        }
    }

    @Override
    public final synchronized void abandon() {
        this.abandoned = true;
    }

    /**
     * Copies part of a reply into an array the caller handed in, unless the caller has stopped waiting for it. Shares
     * the monitor of {@link #abandon()}, so nothing is written once that has returned.
     *
     * @param src the reply
     * @param srcPos where the part starts
     * @param dst the caller's array
     * @param dstPos where to put it
     * @param length how long it is
     */
    protected final synchronized void copyToCaller(final byte[] src, final int srcPos, final byte[] dst, final int dstPos,
            final int length) {
        if (!this.abandoned) {
            System.arraycopy(src, srcPos, dst, dstPos, length);
        }
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2#reset()
     */
    @Override
    public void reset() {
        super.reset();
        this.received = false;
        this.abandoned = false;
    }

    /**
     * An interim reply only announces that the request will be answered later (MS-SMB2 3.2.5.1.5).
     */
    private boolean isInterim() {
        return isAsync() && getStatus() == NtStatus.NT_STATUS_PENDING;
    }

    /**
     * Records the signature of the request this answers, which some error replies send back instead of their own.
     */
    void setRequestSignature(final byte[] requestSignature) {
        this.requestSignature = requestSignature;
    }

    /**
     * @return the signature of the request this answers, or null if none was recorded
     */
    public byte[] getRequestSignature() {
        return this.requestSignature;
    }

    /**
     * Whether the answer to this request has to be signed even when it reports an error a server may otherwise send
     * without a signature.
     */
    protected boolean isSignatureMandatory() {
        return false;
    }

    /**
     * Whether a server may send a reply with this status without a valid signature: the session is gone, so there is no
     * key to sign with, or the request failed before the server got as far as signing. Samba's client accepts the same
     * error statuses.
     *
     * @param status
     *            status of the reply
     * @param header
     *            buffer holding the SMB2 header of the reply
     * @param start
     *            where that header starts
     * @param requestSignature
     *            signature of the request being answered, may be null
     * @return whether the reply may be unsigned
     */
    public static boolean mayBeUnsigned(final int status, final byte[] header, final int start, final byte[] requestSignature) {
        return switch (status) {
        // Samba answers with the signed flag set and a signature that does not verify.
        case STATUS_USER_SESSION_DELETED -> true;
        // The signature field is then empty, or as the request had it.
        case NtStatus.NT_STATUS_NETWORK_NAME_DELETED, STATUS_FILE_CLOSED, NtStatus.NT_STATUS_INVALID_PARAMETER -> {
            final byte[] signature = Arrays.copyOfRange(header, start + SIGNATURE_OFFSET, start + SIGNATURE_OFFSET + 16);
            yield Arrays.equals(signature, new byte[16]) || Arrays.equals(signature, requestSignature);
        }
        default -> false;
        };
    }

    /**
     * Whether the server is not expected to have signed this reply. None of the cases accepted here lets a request
     * succeed.
     */
    private boolean isSignatureNotExpected(final byte[] buffer, final int start) {
        if (isInterim()) {
            // MS-SMB2 3.2.5.1.3
            return true;
        }
        if (!mayBeUnsigned(getStatus(), buffer, start, this.requestSignature)) {
            return false;
        }
        // Only where the reply is decoded as an error: for some IOCTLs INVALID_PARAMETER carries data.
        return getStatus() == STATUS_USER_SESSION_DELETED || !isSignatureMandatory() && isErrorResponseStatus();
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#received()
     */
    @Override
    public final void received() {
        if (isInterim()) {
            synchronized (this) {
                notifyAll();
            }
            return;
        }
        this.received = true;
        synchronized (this) {
            notifyAll();
        }
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#exception(java.lang.Exception)
     */
    @Override
    public final void exception(final Exception e) {
        // a waiter looks for a failure and then for the reply, holding this monitor: set in between, a failed
        // request would read as answered
        synchronized (this) {
            this.error = true;
            this.exception = e;
            this.received = true;
            notifyAll();
        }
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#error()
     */
    @Override
    public final void error() {
        this.error = true;
        synchronized (this) {
            notifyAll();
        }
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#clearReceived()
     */
    @Override
    public final void clearReceived() {
        this.received = false;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#isReceived()
     */
    @Override
    public final boolean isReceived() {
        return this.received;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#isError()
     */
    @Override
    public final boolean isError() {
        return this.error;
    }

    /**
     * Checks whether this SMB2 response packet has been signed.
     *
     * @return whether the packet has been signed.
     */
    public boolean isSigned() {
        return (getFlags() & SMB2_FLAGS_SIGNED) != 0;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#getExpiration()
     */
    @Override
    public Long getExpiration() {
        return this.expiration;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#setExpiration(java.lang.Long)
     */
    @Override
    public void setExpiration(final Long exp) {
        this.expiration = exp;
    }

    /**
     * Checks whether the asynchronous interim response has been handled.
     *
     * @return whether the interim response has been handled
     */
    public boolean isAsyncHandled() {
        return this.asyncHandled;
    }

    /**
     * Sets whether the asynchronous interim response has been handled.
     *
     * @param asyncHandled
     *            the asyncHandled to set
     */
    public void setAsyncHandled(final boolean asyncHandled) {
        this.asyncHandled = asyncHandled;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#getException()
     */
    @Override
    public Exception getException() {
        return this.exception;
    }

    /**
     *
     * @return error status code
     */
    @Override
    public final int getErrorCode() {
        return getStatus();
    }

    /**
     *
     * @return whether signature verification failed
     */
    @Override
    public final boolean isVerifyFailed() {
        return this.verifyFailed;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#getGrantedCredits()
     */
    @Override
    public int getGrantedCredits() {
        return getCredit();
    }

    /**
     * {@inheritDoc}
     *
     * @throws SMBProtocolDecodingException if there is an error decoding the response
     *
     * @see org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2#haveResponse(byte[], int, int)
     */
    @Override
    protected void haveResponse(final byte[] buffer, final int start, final int len) throws SMBProtocolDecodingException {
        if (isRetainPayload()) {
            final byte[] payload = new byte[len];
            System.arraycopy(buffer, start, payload, 0, len);
            setRawPayload(payload);
        }

        if (!verifySignature(buffer, start, len)) {
            throw new SMBProtocolDecodingException("Signature verification failed for " + getClass().getName());
        }

        setAsyncHandled(false);
        received();
    }

    /**
     *
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.util.transport.Response#verifySignature(byte[], int, int)
     */
    @Override
    public boolean verifySignature(final byte[] buffer, final int i, final int size) {
        // observed too that signatures on error responses are sometimes wrong??
        // Looks like the failure case also is just reflecting back the signature we sent

        // with SMB3's negotiation validation it's no longer possible to ignore this (on the validation response)
        // make sure that validation is performed in any case
        final Smb2SigningDigest dgst = getDigest();
        if (dgst != null && !isSignatureNotExpected(buffer, i)
                && (getConfig().isRequireSecureNegotiate() || getErrorCode() == NtStatus.NT_STATUS_SUCCESS)) {
            // TODO: SMB2 - do we need to check the MIDs?
            // We only read what we were waiting for, so first guess would be no.
            final boolean verify = dgst.verify(buffer, i, size, 0, this);
            this.verifyFailed = verify;
            return !verify;
        }
        return true;
    }

}
