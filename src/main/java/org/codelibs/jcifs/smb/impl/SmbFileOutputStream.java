/* org.codelibs.jcifs.smb smb client library in Java
 * Copyright (C) 2000  "Michael B. Allen" <jcifs at samba dot org>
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

import java.io.IOException;
import java.io.OutputStream;

import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.internal.fscc.FileEndOfFileInformation;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWrite;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWriteAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWriteAndXResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWriteResponse;
import org.codelibs.jcifs.smb.internal.smb2.info.Smb2SetInfoRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2FlushRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * This <code>OutputStream</code> can write bytes to a file on an SMB file server.
 */

public class SmbFileOutputStream extends OutputStream {

    private static final Logger log = LoggerFactory.getLogger(SmbFileOutputStream.class);

    private final SmbFile file;
    private final boolean append;

    private boolean useNTSmbs;
    private int openFlags;

    private final int access;

    private int writeSize;

    private int writeSizeFile;
    private long fp;
    private byte[] tmp = new byte[1];
    private SmbComWriteAndX reqx;
    private SmbComWriteAndXResponse rspx;
    private SmbComWrite req;
    private SmbComWriteResponse rsp;

    private SmbFileHandleImpl handle;

    private final int sharing;

    private final boolean smb2;

    /**
     * Creates an {@link java.io.OutputStream} for writing bytes to a file on
     * an SMB server represented by the {@link org.codelibs.jcifs.smb.impl.SmbFile} parameter. See
     * {@link org.codelibs.jcifs.smb.impl.SmbFile} for a detailed description and examples of
     * the smb URL syntax.
     *
     * @param file
     *            An <code>SmbFile</code> specifying the file to write to
     * @throws SmbException if an SMB error occurs
     */
    public SmbFileOutputStream(final SmbFile file) throws SmbException {
        this(file, false);
    }

    /**
     * Creates an {@link java.io.OutputStream} for writing bytes to a file
     * on an SMB server addressed by the <code>SmbFile</code> parameter. See
     * {@link org.codelibs.jcifs.smb.impl.SmbFile} for a detailed description and examples of
     * the smb URL syntax. If the second argument is <code>true</code>, then
     * bytes will be written to the end of the file rather than the beginning.
     *
     * @param file
     *            An <code>SmbFile</code> representing the file to write to
     * @param append
     *            Append to the end of file
     * @throws SmbException if an SMB error occurs
     */

    public SmbFileOutputStream(final SmbFile file, final boolean append) throws SmbException {
        this(file, append, append ? SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_APPEND
                : SmbConstants.O_CREAT | SmbConstants.O_WRONLY | SmbConstants.O_TRUNC, 0, SmbConstants.DEFAULT_SHARING);
    }

    SmbFileOutputStream(final SmbFile file, final boolean append, final int openFlags, final int access, final int sharing)
            throws SmbException {
        this.file = file;
        this.append = append;
        this.openFlags = openFlags;
        this.sharing = sharing;
        this.access = access | SmbConstants.FILE_WRITE_DATA;

        try (SmbTreeHandleImpl th = file.ensureTreeConnected()) {
            this.smb2 = th.isSMB2();
            try (SmbFileHandleImpl fh = ensureOpen()) {
                if (append) {
                    this.fp = fh.getInitialSize();
                }
                init(th);
                if (!append && this.smb2) {
                    // no open option for truncating, need to truncate the file
                    final Smb2SetInfoRequest treq = new Smb2SetInfoRequest(th.getConfig(), fh.getFileId());
                    treq.setFileInformation(new FileEndOfFileInformation(0));
                    th.send(treq, RequestParam.NO_RETRY);
                }
            }
        } catch (final CIFSException e) {
            throw SmbException.wrap(e);
        }
    }

    SmbFileOutputStream(final SmbFile file, final SmbTreeHandleImpl th, final SmbFileHandleImpl handle, final int openFlags,
            final int access, final int sharing) throws CIFSException {
        this.file = file;
        this.handle = handle;
        this.openFlags = openFlags;
        this.access = access;
        this.sharing = sharing;
        this.append = false;
        this.smb2 = th.isSMB2();
        init(th);
    }

    /**
     * Initialize the output stream with the tree handle configuration.
     *
     * @param th the tree handle to use for configuration
     * @throws CIFSException if an error occurs during initialization
     */
    protected final void init(final SmbTreeHandleImpl th) throws CIFSException {
        final int sendBufferSize = th.getSendBufferSize();

        /*
         * A file stream is already open by the time this runs, so a reopen after a dropped connection must neither
         * create nor truncate the file again: the stream carries on writing at the position it had reached, and
         * truncating would leave everything before that position as a hole.
         */
        this.openFlags &= ~(SmbConstants.O_CREAT | SmbConstants.O_TRUNC);

        if (this.smb2) {
            this.writeSize = sendBufferSize;
            this.writeSizeFile = sendBufferSize;
            return;
        }

        this.writeSize = sendBufferSize - 70;

        this.useNTSmbs = th.hasCapability(SmbConstants.CAP_NT_SMBS);
        if (!this.useNTSmbs) {
            log.debug("No support for NT SMBs");
        }

        // there seems to be a bug with some servers that causes corruption if using signatures +
        // CAP_LARGE_WRITE
        if (th.hasCapability(SmbConstants.CAP_LARGE_WRITEX) && !th.areSignaturesActive()) {
            this.writeSizeFile = Math.min(th.getConfig().getSendBufferSize() - 70, 0xFFFF - 70);
        } else {
            log.debug("No support or SMB signing is enabled, not enabling large writes");
            this.writeSizeFile = this.writeSize;
        }

        if (log.isDebugEnabled()) {
            log.debug("Negotiated file write size is " + this.writeSizeFile);
        }

        if (this.useNTSmbs) {
            this.reqx = new SmbComWriteAndX(th.getConfig());
            this.rspx = new SmbComWriteAndXResponse(th.getConfig());
        } else {
            this.req = new SmbComWrite(th.getConfig());
            this.rsp = new SmbComWriteResponse(th.getConfig());
        }
    }

    /**
     * Ensures that the file descriptor is openend
     *
     * @throws CIFSException if an error occurs opening the file
     */
    public void open() throws CIFSException {
        try (SmbFileHandleImpl fh = ensureOpen()) {}
    }

    /**
     * Closes this output stream and releases any system resources associated
     * with it.
     *
     * @throws IOException
     *             if a network error occurs
     */

    @Override
    public void close() throws IOException {
        try {
            if (this.handle != null && this.handle.isValid()) {
                this.handle.close();
            }
        } finally {
            this.file.clearAttributeCache();
            this.tmp = null;
        }
    }

    /**
     * Asks the server to commit what has been written to stable storage.
     *
     * <p>
     * Every write is sent as it is made, so there is no buffer here to push. What this does is send the durability
     * barrier: without it the data a write returned from can still be sitting in the server's cache, and a caller
     * that called {@code flush()} has no way to tell. Nothing is sent on SMB1, which has no equivalent request, or
     * for a stream that is not open.
     * </p>
     *
     * @throws IOException if the flush cannot be sent
     */
    @Override
    public void flush() throws IOException {
        if (!this.smb2) {
            return;
        }
        try (SmbFileHandleImpl fh = ensureOpen()) {
            // Not gated on the handle still being valid: ensureOpen() reopens a stale one, and a reconnect is
            // exactly when the caller most wants what it wrote committed.
            try (SmbTreeHandleImpl th = fh.getTree()) {
                th.send(new Smb2FlushRequest(th.getConfig(), fh.getFileId()), RequestParam.NO_RETRY);
            }
        } catch (final CIFSException e) {
            throw SmbException.wrap(e);
        }
    }

    /**
     * Writes the specified byte to this file output stream.
     *
     * @throws IOException
     *             if a network error occurs
     */

    @Override
    public void write(final int b) throws IOException {
        this.tmp[0] = (byte) b;
        write(this.tmp, 0, 1);
    }

    /**
     * Writes b.length bytes from the specified byte array to this
     * file output stream.
     *
     * @throws IOException
     *             if a network error occurs
     */

    @Override
    public void write(final byte[] b) throws IOException {
        write(b, 0, b.length);
    }

    /**
     * Tests whether the output stream is currently open.
     *
     * @return whether the stream is open
     */
    public boolean isOpen() {
        return this.handle != null && this.handle.isValid();
    }

    /**
     * Ensures that the file handle is open and returns it.
     *
     * @return the open file handle
     * @throws CIFSException if an error occurs opening the file
     */
    protected synchronized SmbFileHandleImpl ensureOpen() throws CIFSException {
        if (!isOpen()) {
            // one extra acquire to keep this open till the stream is released
            this.handle = this.file.openUnshared(this.openFlags, this.access, this.sharing, SmbConstants.ATTR_NORMAL, 0).acquire();
            if (this.append) {
                this.fp = this.handle.getInitialSize();
                if (log.isDebugEnabled()) {
                    log.debug("File pointer is at " + this.fp);
                }
            }
            return this.handle;
        }

        log.trace("File already open");
        return this.handle.acquire();
    }

    /**
     * Ensures that the tree connection is established.
     *
     * @return the tree handle
     * @throws CIFSException if an error occurs connecting to the tree
     */
    protected SmbTreeHandleImpl ensureTreeConnected() throws CIFSException {
        return this.file.ensureTreeConnected();
    }

    /**
     * Writes len bytes from the specified byte array starting at
     * offset off to this file output stream.
     *
     * @param b
     *            The array
     * @param off the start offset in the data
     * @param len the number of bytes to write
     * @throws IOException
     *             if a network error occurs
     */

    @Override
    public void write(final byte[] b, final int off, final int len) throws IOException {
        writeDirect(b, off, len, 0);
    }

    /**
     * Just bypasses TransWaitNamedPipe - used by DCERPC bind.
     *
     * @param b the byte array containing the data to write
     * @param off the start offset in the data
     * @param len the number of bytes to write
     * @param flags write operation flags
     * @throws IOException if an I/O error occurs
     */
    public void writeDirect(final byte[] b, int off, int len, final int flags) throws IOException {
        if (len <= 0) {
            return;
        }

        if (this.tmp == null) {
            throw new IOException("Bad file descriptor");
        }

        try (SmbFileHandleImpl fh = ensureOpen(); SmbTreeHandleImpl th = fh.getTree()) {
            if (log.isDebugEnabled()) {
                log.debug("write: fid=" + fh + ",off=" + off + ",len=" + len + ",fp=" + this.fp);
            }

            int w;
            do {
                final int blockSize = this.file.getType() == SmbConstants.TYPE_FILESYSTEM ? this.writeSizeFile : this.writeSize;
                w = len > blockSize ? blockSize : len;

                long cnt;
                if (this.smb2) {
                    final Smb2WriteRequest wr = new Smb2WriteRequest(th.getConfig(), fh.getFileId());
                    wr.setOffset(this.fp);
                    wr.setAllowCreditAdjustment(this.file.getType() == SmbConstants.TYPE_FILESYSTEM);
                    wr.setRemainingBytes(len - w);
                    wr.setData(b, off, w);

                    final Smb2WriteResponse resp = th.send(wr, RequestParam.NO_RETRY);
                    cnt = resp.getCount();
                } else if (this.useNTSmbs) {
                    this.reqx.setParam(fh.getFid(), this.fp, len - w, b, off, w);
                    if ((flags & 1) != 0) {
                        this.reqx.setParam(fh.getFid(), this.fp, len, b, off, w);
                        this.reqx.setWriteMode(0x8);
                    } else {
                        this.reqx.setWriteMode(0);
                    }

                    th.send(this.reqx, this.rspx, RequestParam.NO_RETRY);
                    cnt = this.rspx.getCount();
                } else {
                    if (log.isTraceEnabled()) {
                        log.trace(String.format("Wrote at %d remain %d off %d len %d", this.fp, len - w, off, w));
                    }
                    // SMB_COM_WRITE carries 32 bits of the offset: what is beyond would be written from the start again
                    if (this.fp > 0xFFFF_FFFFL) {
                        throw new IOException("The server cannot write beyond 4 GiB");
                    }
                    this.req.setParam(fh.getFid(), this.fp, len - w, b, off, w);
                    th.send(this.req, this.rsp, RequestParam.NO_RETRY);
                    cnt = this.rsp.getCount();
                    if (log.isTraceEnabled()) {
                        log.trace(String.format("Wrote at %d remain %d off %d len %d", this.fp, len - w, off, w));
                    }
                }

                if (cnt <= 0) {
                    throw new IOException("Server returned zero-length write while " + len + " bytes remained");
                }
                this.fp += cnt;
                len -= cnt;
                off += cnt;
            } while (len > 0);
        }
    }

}
