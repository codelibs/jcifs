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
package org.codelibs.jcifs.smb.internal.smb2.nego;

import java.util.Date;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.internal.CommonServerMessageBlock;
import org.codelibs.jcifs.smb.internal.SMBProtocolDecodingException;
import org.codelibs.jcifs.smb.internal.SmbNegotiationRequest;
import org.codelibs.jcifs.smb.internal.SmbNegotiationResponse;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2Request;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2Response;
import org.codelibs.jcifs.smb.internal.smb2.Smb2Constants;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2ReadResponse;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteRequest;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.codelibs.jcifs.smb.util.Hexdump;
import org.codelibs.jcifs.smb.util.transport.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * SMB2 Negotiate Protocol response message.
 *
 * This response contains the server's protocol capabilities,
 * security mode, and negotiated dialect version.
 *
 * @author mbechler
 */
public class Smb2NegotiateResponse extends ServerMessageBlock2Response implements SmbNegotiationResponse {

    private static final Logger log = LoggerFactory.getLogger(Smb2NegotiateResponse.class);

    private int securityMode;
    private int dialectRevision;
    private final byte[] serverGuid = new byte[16];
    private int capabilities;
    private int commonCapabilities;
    private int maxTransactSize;
    private int maxReadSize;
    private int maxWriteSize;
    private long systemTime;
    private long serverStartTime;
    private NegotiateContextResponse[] negotiateContexts;
    private byte[] securityBuffer;
    private DialectVersion selectedDialect;

    private boolean supportsEncryption;
    private int selectedCipher = -1;
    private int selectedPreauthHash = -1;
    private int selectedSigningAlgorithm = -1;
    /**
     * What the server agreed to compress with, empty when it declined and null when
     * compression was never asked for. Empty and null are kept apart because only the
     * first means the question was put and answered.
     */
    private int[] compressionAlgorithms;

    /**
     * Constructs an SMB2 negotiate response with the given configuration.
     *
     * @param cfg the configuration for this response
     */
    public Smb2NegotiateResponse(final Configuration cfg) {
        super(cfg);
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#getInitialCredits()
     */
    @Override
    public int getInitialCredits() {
        return getCredit();
    }

    /**
     * Gets the SMB dialect revision selected by the server.
     *
     * @return the dialectRevision
     */
    public int getDialectRevision() {
        return this.dialectRevision;
    }

    /**
     * Gets the server GUID used for identification.
     *
     * @return the serverGuid
     */
    public byte[] getServerGuid() {
        return this.serverGuid;
    }

    /**
     * @return the selectedDialect
     */
    @Override
    public DialectVersion getSelectedDialect() {
        return this.selectedDialect;
    }

    /**
     * Gets the encryption cipher selected for SMB3 encryption.
     *
     * @return the selectedCipher
     */
    public int getSelectedCipher() {
        return this.selectedCipher;
    }

    /**
     * Gets the compression algorithms the server agreed to.
     *
     * @return the agreed algorithms, an empty array if the server declined, or null if
     *         compression was not negotiated at all
     */
    public int[] getCompressionAlgorithms() {
        return this.compressionAlgorithms;
    }

    /**
     * Whether a message on this connection may arrive compressed.
     *
     * @return true when at least one compression algorithm was agreed
     */
    public boolean isCompressionNegotiated() {
        return this.compressionAlgorithms != null && this.compressionAlgorithms.length > 0;
    }

    /**
     * Gets the pre-authentication integrity hash algorithm selected for SMB 3.1.1.
     *
     * @return the selectedPreauthHash
     */
    public int getSelectedPreauthHash() {
        return this.selectedPreauthHash;
    }

    /**
     * Gets the signing algorithm selected for SMB 3.1.1.
     *
     * <p>
     * {@code -1} when the server returned no SIGNING_CAPABILITIES context, which a 3.1.1 server is free to do and
     * which means AES-128-CMAC (MS-SMB2 3.3.5.4) - the algorithm this client used before the context was offered.
     * </p>
     *
     * @return the selectedSigningAlgorithm, or -1 if none was negotiated
     */
    public int getSelectedSigningAlgorithm() {
        return this.selectedSigningAlgorithm;
    }

    /**
     * Gets the capabilities returned by the server.
     *
     * @return the server returned capabilities
     */
    public final int getCapabilities() {
        return this.capabilities;
    }

    /**
     * Gets the common capabilities negotiated between client and server.
     *
     * @return the common/negotiated capabilities
     */
    public final int getCommonCapabilities() {
        return this.commonCapabilities;
    }

    /**
     * Gets the initial security blob for authentication negotiation.
     *
     * @return initial security blob
     */
    public byte[] getSecurityBlob() {
        return this.securityBuffer;
    }

    /**
     * Gets the maximum transaction size supported by the server.
     *
     * @return the maxTransactSize
     */
    public int getMaxTransactSize() {
        return this.maxTransactSize;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#getTransactionBufferSize()
     */
    @Override
    public int getTransactionBufferSize() {
        return getMaxTransactSize();
    }

    /**
     * Gets the negotiate contexts from the SMB 3.1.1 negotiation response.
     *
     * @return the negotiateContexts
     */
    public NegotiateContextResponse[] getNegotiateContexts() {
        return this.negotiateContexts;
    }

    /**
     * Gets the server start time timestamp.
     *
     * @return the serverStartTime
     */
    public long getServerStartTime() {
        return this.serverStartTime;
    }

    /**
     * Gets the security mode flags from the server.
     *
     * @return the securityMode
     */
    public int getSecurityMode() {
        return this.securityMode;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#haveCapabilitiy(int)
     */
    @Override
    public boolean haveCapabilitiy(final int cap) {
        return (this.commonCapabilities & cap) == cap;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#isDFSSupported()
     */
    @Override
    public boolean isDFSSupported() {
        return !getConfig().isDfsDisabled() && haveCapabilitiy(Smb2Constants.SMB2_GLOBAL_CAP_DFS);
    }

    /**
     * Checks whether SMB3 encryption is supported by the server.
     *
     * @return whether SMB encryption is supported by the server
     */
    public boolean isEncryptionSupported() {
        return this.supportsEncryption;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#canReuse(org.codelibs.jcifs.smb.CIFSContext, boolean)
     */
    @Override
    public boolean canReuse(final CIFSContext tc, final boolean forceSigning) {
        return getConfig().equals(tc.getConfig());
    }

    @Override
    public boolean isValid(final CIFSContext tc, final SmbNegotiationRequest req) {
        if (!isReceived() || getStatus() != 0) {
            return false;
        }

        if (req.isSigningEnforced() && !isSigningEnabled()) {
            log.error("Signing is enforced but server does not allow it");
            return false;
        }

        if (getDialectRevision() == Smb2Constants.SMB2_DIALECT_ANY) {
            log.error("Server returned ANY dialect");
            return false;
        }

        final Smb2NegotiateRequest r = (Smb2NegotiateRequest) req;

        DialectVersion selected = null;
        for (final DialectVersion dv : DialectVersion.values()) {
            if (!dv.isSMB2()) {
                continue;
            }
            if (dv.getDialect() == getDialectRevision()) {
                selected = dv;
            }
        }

        if (selected == null) {
            log.error("Server returned an unknown dialect");
            return false;
        }

        if (!selected.atLeast(getConfig().getMinimumVersion()) || !selected.atMost(getConfig().getMaximumVersion())) {
            log.error(String.format("Server selected an disallowed dialect version %s (min: %s max: %s)", selected,
                    getConfig().getMinimumVersion(), getConfig().getMaximumVersion()));
            return false;
        }
        this.selectedDialect = selected;

        // Filter out unsupported capabilities
        this.commonCapabilities = r.getCapabilities() & this.capabilities;
        // The client may offer SMB 2.1 or later and still settle on SMB 2.0.2.
        // CreditCharge is reserved on that dialect even if the server echoed LARGE_MTU.
        if (!selected.atLeast(DialectVersion.SMB210)) {
            this.commonCapabilities &= ~Smb2Constants.SMB2_GLOBAL_CAP_LARGE_MTU;
        }

        if ((this.commonCapabilities & Smb2Constants.SMB2_GLOBAL_CAP_ENCRYPTION) != 0) {
            this.supportsEncryption = tc.getConfig().isEncryptionEnabled();
        }

        if (this.selectedDialect.atLeast(DialectVersion.SMB311) && !checkNegotiateContexts(r, this.commonCapabilities)) {
            return false;
        }

        final int maxBufferSize = tc.getConfig().getTransactionBufferSize();
        if (haveCapabilitiy(Smb2Constants.SMB2_GLOBAL_CAP_LARGE_MTU)) {
            // Multi-credit was granted, so one transfer may span several credits worth of payload. This hangs off
            // the capability rather than off the size the server offered, because a server offers a large size
            // whether or not it granted multi-credit - Samba offers 8 MiB either way - and without the capability
            // there are no credits to pay for a transfer that large.
            final int transferCeiling = Math.min(tc.getConfig().getMaximumTransferSize(), Smb2Constants.MAX_TRANSFER_SIZE);
            this.maxReadSize = Math.min(transferCeiling, this.maxReadSize) & ~0x7;
            this.maxWriteSize = Math.min(transferCeiling, this.maxWriteSize) & ~0x7;
        } else {
            this.maxReadSize =
                    Math.min(maxBufferSize - Smb2ReadResponse.OVERHEAD, Math.min(tc.getConfig().getReceiveBufferSize(), this.maxReadSize))
                            & ~0x7;
            this.maxWriteSize =
                    Math.min(maxBufferSize - Smb2WriteRequest.OVERHEAD, Math.min(tc.getConfig().getSendBufferSize(), this.maxWriteSize))
                            & ~0x7;
        }
        this.maxTransactSize = Math.min(maxBufferSize - 512, this.maxTransactSize) & ~0x7;

        return true;
    }

    private boolean checkNegotiateContexts(final Smb2NegotiateRequest req, final int caps) {
        if (this.negotiateContexts == null || this.negotiateContexts.length == 0) {
            log.error("Response lacks negotiate contexts");
            return false;
        }

        boolean foundPreauth = false, foundEnc = false, foundSigning = false, foundCompression = false;
        for (final NegotiateContextResponse ncr : this.negotiateContexts) {
            if (ncr == null) {
                continue;
            }
            if (!foundSigning && ncr.getContextType() == SigningNegotiateContext.NEGO_CTX_SIGNING_TYPE) {
                foundSigning = true;
                final SigningNegotiateContext sign = (SigningNegotiateContext) ncr;
                if (!checkSigningContext(req, sign)) {
                    return false;
                }
                this.selectedSigningAlgorithm = sign.getSigningAlgos()[0];
                continue;
            }
            if (ncr.getContextType() == SigningNegotiateContext.NEGO_CTX_SIGNING_TYPE) {
                log.error("Multiple signing negotiate contexts");
                return false;
            }
            if (!foundCompression && ncr.getContextType() == CompressionNegotiateContext.NEGO_CTX_COMPRESSION_TYPE) {
                foundCompression = true;
                final CompressionNegotiateContext comp = (CompressionNegotiateContext) ncr;
                final int[] selected = comp.getAlgorithms();
                if (selected.length == 1 && selected[0] == CompressionNegotiateContext.COMPRESSION_NONE) {
                    // MS-SMB2 3.2.5.2: NONE on its own is the server declining, which is not
                    // an error. Recording it as an empty list rather than failing is what
                    // keeps a connection to such a server working exactly as it did before.
                    this.compressionAlgorithms = new int[0];
                    continue;
                }
                if (!checkCompressionContext(req, comp)) {
                    return false;
                }
                this.compressionAlgorithms = selected;
                continue;
            }
            if (ncr.getContextType() == CompressionNegotiateContext.NEGO_CTX_COMPRESSION_TYPE) {
                log.error("Multiple compression negotiate contexts");
                return false;
            }
            if (!foundEnc && ncr.getContextType() == EncryptionNegotiateContext.NEGO_CTX_ENC_TYPE) {
                foundEnc = true;
                final EncryptionNegotiateContext enc = (EncryptionNegotiateContext) ncr;
                if (!checkEncryptionContext(req, enc)) {
                    return false;
                }
                this.selectedCipher = enc.getCiphers()[0];
                this.supportsEncryption = true;
            } else if (ncr.getContextType() == EncryptionNegotiateContext.NEGO_CTX_ENC_TYPE) {
                log.error("Multiple encryption negotiate contexts");
                return false;
            } else if (!foundPreauth && ncr.getContextType() == PreauthIntegrityNegotiateContext.NEGO_CTX_PREAUTH_TYPE) {
                foundPreauth = true;
                final PreauthIntegrityNegotiateContext pi = (PreauthIntegrityNegotiateContext) ncr;
                if (!checkPreauthContext(req, pi)) {
                    return false;
                }
                this.selectedPreauthHash = pi.getHashAlgos()[0];
            } else if (ncr.getContextType() == PreauthIntegrityNegotiateContext.NEGO_CTX_PREAUTH_TYPE) {
                log.error("Multiple preauth negotiate contexts");
                return false;
            }
        }

        if (!foundPreauth) {
            log.error("Missing preauth negotiate context");
            return false;
        }
        if (!foundEnc && (caps & Smb2Constants.SMB2_GLOBAL_CAP_ENCRYPTION) != 0) {
            log.error("Missing encryption negotiate context");
            return false;
        }
        if (!foundEnc) {
            log.debug("No encryption support");
        }
        return true;
    }

    private static boolean checkPreauthContext(final Smb2NegotiateRequest req, final PreauthIntegrityNegotiateContext pc) {
        if (pc.getHashAlgos() == null || pc.getHashAlgos().length != 1) {
            log.error("Server returned no hash selection");
            return false;
        }

        PreauthIntegrityNegotiateContext rpc = null;
        for (final NegotiateContextRequest rnc : req.getNegotiateContexts()) {
            if (rnc instanceof PreauthIntegrityNegotiateContext) {
                rpc = (PreauthIntegrityNegotiateContext) rnc;
            }
        }
        if (rpc == null) {
            return false;
        }

        boolean valid = false;
        for (final int hash : rpc.getHashAlgos()) {
            if (hash == pc.getHashAlgos()[0]) {
                valid = true;
            }
        }
        if (!valid) {
            log.error("Server returned invalid hash selection");
            return false;
        }
        return true;
    }

    /**
     * Validates a SIGNING_CAPABILITIES context in the response.
     *
     * <p>
     * An absent context is not an error - a 3.1.1 server may ignore it, and AES-128-CMAC then applies - but a
     * context naming an algorithm the client did not offer is, for the same reason the cipher selection is checked
     * against the request: otherwise a server could steer the client onto an algorithm it deliberately excluded.
     * </p>
     */
    private static boolean checkSigningContext(final Smb2NegotiateRequest req, final SigningNegotiateContext sc) {
        if (sc.getSigningAlgos() == null || sc.getSigningAlgos().length != 1) {
            log.error("Server returned no signing algorithm selection");
            return false;
        }

        SigningNegotiateContext rsc = null;
        for (final NegotiateContextRequest rnc : req.getNegotiateContexts()) {
            if (rnc instanceof SigningNegotiateContext) {
                rsc = (SigningNegotiateContext) rnc;
            }
        }
        if (rsc == null) {
            return false;
        }

        boolean valid = false;
        for (final int algo : rsc.getSigningAlgos()) {
            if (algo == sc.getSigningAlgos()[0]) {
                valid = true;
            }
        }
        if (!valid) {
            log.error("Server returned invalid signing algorithm selection");
            return false;
        }
        return true;
    }

    private static boolean checkEncryptionContext(final Smb2NegotiateRequest req, final EncryptionNegotiateContext ec) {
        if (ec.getCiphers() == null || ec.getCiphers().length != 1) {
            log.error("Server returned no cipher selection");
            return false;
        }

        EncryptionNegotiateContext rec = null;
        for (final NegotiateContextRequest rnc : req.getNegotiateContexts()) {
            if (rnc instanceof EncryptionNegotiateContext) {
                rec = (EncryptionNegotiateContext) rnc;
            }
        }
        if (rec == null) {
            return false;
        }

        boolean valid = false;
        for (final int cipher : rec.getCiphers()) {
            if (cipher == ec.getCiphers()[0]) {
                valid = true;
            }
        }
        if (!valid) {
            log.error("Server returned invalid cipher selection");
            return false;
        }
        return true;
    }

    private static boolean checkCompressionContext(final Smb2NegotiateRequest req, final CompressionNegotiateContext cc) {
        if (cc.getAlgorithms() == null || cc.getAlgorithms().length == 0) {
            log.error("Server returned no compression selection");
            return false;
        }

        CompressionNegotiateContext offered = null;
        for (final NegotiateContextRequest rnc : req.getNegotiateContexts()) {
            if (rnc instanceof CompressionNegotiateContext) {
                offered = (CompressionNegotiateContext) rnc;
            }
        }
        if (offered == null) {
            log.error("Server returned a compression selection that was never asked for");
            return false;
        }

        // MS-SMB2 3.2.5.2: every algorithm named has to be one that was offered. The
        // offer says what this client can decompress, so agreeing to anything else
        // would be promising to read something it cannot.
        for (final int selected : cc.getAlgorithms()) {
            boolean offeredIt = false;
            for (final int algorithm : offered.getAlgorithms()) {
                if (algorithm == selected) {
                    offeredIt = true;
                }
            }
            if (!offeredIt) {
                log.error("Server selected compression algorithm " + selected + ", which was not offered");
                return false;
            }
        }
        return true;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#getReceiveBufferSize()
     */
    @Override
    public int getReceiveBufferSize() {
        return this.maxReadSize;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#getSendBufferSize()
     */
    @Override
    public int getSendBufferSize() {
        return this.maxWriteSize;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#isSigningEnabled()
     */
    @Override
    public boolean isSigningEnabled() {
        return (this.securityMode & Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED) != 0;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#isSigningRequired()
     */
    @Override
    public boolean isSigningRequired() {
        return (this.securityMode & Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED) != 0;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#isSigningNegotiated()
     */
    @Override
    public boolean isSigningNegotiated() {
        return isSigningRequired();
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#setupRequest(org.codelibs.jcifs.smb.internal.CommonServerMessageBlock)
     */
    @Override
    public void setupRequest(final CommonServerMessageBlock request) {
        if (!(request instanceof final ServerMessageBlock2Request<?> smb2Request)
                || !haveCapabilitiy(Smb2Constants.SMB2_GLOBAL_CAP_LARGE_MTU)) {
            // CreditCharge is reserved before SMB 2.1, and a server that did not grant multi-credit rejects a
            // request that charges for more than one credit. It stays zero unless both ends agreed on it.
            return;
        }
        // Each command has its own header and consumes its own range of message ids,
        // even if the transport later splits the chain into separate sends.
        for (ServerMessageBlock2Request<?> part = smb2Request; part != null; part = part.getNext()) {
            part.setCreditCharge(part.getCreditCost());
        }
    }

    /**
     *
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.SmbNegotiationResponse#setupResponse(org.codelibs.jcifs.smb.util.transport.Response)
     */
    @Override
    public void setupResponse(final Response resp) {
    }

    @Override
    protected int readBytesWireFormat(final byte[] buffer, int bufferIndex) throws SMBProtocolDecodingException {
        final int start = bufferIndex;

        final int structureSize = SMBUtil.readInt2(buffer, bufferIndex);
        if (structureSize != 65) {
            throw new SMBProtocolDecodingException("Structure size is not 65");
        }

        this.securityMode = SMBUtil.readInt2(buffer, bufferIndex + 2);
        bufferIndex += 4;

        this.dialectRevision = SMBUtil.readInt2(buffer, bufferIndex);
        final int negotiateContextCount = SMBUtil.readInt2(buffer, bufferIndex + 2);
        bufferIndex += 4;

        System.arraycopy(buffer, bufferIndex, this.serverGuid, 0, 16);
        bufferIndex += 16;

        this.capabilities = SMBUtil.readInt4(buffer, bufferIndex);
        bufferIndex += 4;

        this.maxTransactSize = SMBUtil.readInt4(buffer, bufferIndex);
        bufferIndex += 4;
        this.maxReadSize = SMBUtil.readInt4(buffer, bufferIndex);
        bufferIndex += 4;
        this.maxWriteSize = SMBUtil.readInt4(buffer, bufferIndex);
        bufferIndex += 4;

        this.systemTime = SMBUtil.readTime(buffer, bufferIndex);
        bufferIndex += 8;
        this.serverStartTime = SMBUtil.readTime(buffer, bufferIndex);
        bufferIndex += 8;

        final int securityBufferOffset = SMBUtil.readInt2(buffer, bufferIndex);
        final int securityBufferLength = SMBUtil.readInt2(buffer, bufferIndex + 2);
        bufferIndex += 4;

        final int negotiateContextOffset = SMBUtil.readInt4(buffer, bufferIndex);
        bufferIndex += 4;

        final int hdrStart = getHeaderStart();
        if (hdrStart + securityBufferOffset + securityBufferLength < buffer.length) {
            this.securityBuffer = new byte[securityBufferLength];
            System.arraycopy(buffer, hdrStart + securityBufferOffset, this.securityBuffer, 0, securityBufferLength);
            bufferIndex += securityBufferLength;
        }

        final int pad = (bufferIndex - hdrStart) % 8;
        bufferIndex += pad;

        if (this.dialectRevision == 0x0311 && negotiateContextOffset != 0 && negotiateContextCount != 0) {
            int ncpos = getHeaderStart() + negotiateContextOffset;
            final NegotiateContextResponse[] contexts = new NegotiateContextResponse[negotiateContextCount];
            for (int i = 0; i < negotiateContextCount; i++) {
                if (ncpos < 0 || (long) ncpos + 8 > buffer.length) {
                    throw new SMBProtocolDecodingException("Invalid negotiate context offset");
                }
                final int type = SMBUtil.readInt2(buffer, ncpos);
                final int dataLen = SMBUtil.readInt2(buffer, ncpos + 2);
                ncpos += 4;
                ncpos += 4; // Reserved
                if ((long) ncpos + dataLen > buffer.length) {
                    throw new SMBProtocolDecodingException("Invalid negotiate context data length");
                }
                final NegotiateContextResponse ctx = createContext(type);
                if (ctx != null) {
                    ctx.decode(buffer, ncpos, dataLen);
                    contexts[i] = ctx;
                }
                ncpos += dataLen;
                if (i != negotiateContextCount - 1) {
                    ncpos += pad8(ncpos);
                }
            }
            this.negotiateContexts = contexts;
            return Math.max(bufferIndex, ncpos) - start;
        }

        return bufferIndex - start;
    }

    /**
     * Creates a negotiate context response based on the context type.
     *
     * @param type the negotiate context type
     * @return the appropriate negotiate context response, or null if not recognized
     */
    protected static NegotiateContextResponse createContext(final int type) {
        switch (type) {
        case CompressionNegotiateContext.NEGO_CTX_COMPRESSION_TYPE:
            return new CompressionNegotiateContext();
        case EncryptionNegotiateContext.NEGO_CTX_ENC_TYPE:
            return new EncryptionNegotiateContext();
        case PreauthIntegrityNegotiateContext.NEGO_CTX_PREAUTH_TYPE:
            return new PreauthIntegrityNegotiateContext();
        case SigningNegotiateContext.NEGO_CTX_SIGNING_TYPE:
            return new SigningNegotiateContext();
        }
        return null;
    }

    /**
     * {@inheritDoc}
     *
     * @see org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2#writeBytesWireFormat(byte[], int)
     */
    @Override
    protected int writeBytesWireFormat(final byte[] dst, final int dstIndex) {
        return 0;
    }

    @Override
    public String toString() {
        return ("Smb2NegotiateResponse[" + super.toString() + ",dialectRevision=" + this.dialectRevision + ",securityMode=0x"
                + Hexdump.toHexString(this.securityMode, 1) + ",capabilities=0x" + Hexdump.toHexString(this.capabilities, 8)
                + ",serverTime=" + new Date(this.systemTime));
    }

}
