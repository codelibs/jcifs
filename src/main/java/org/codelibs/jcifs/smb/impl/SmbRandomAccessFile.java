/* org.codelibs.jcifs.smb smb client library in Java
 * Copyright (C) 2003  "Michael B. Allen" <jcifs at samba dot org>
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
import java.net.MalformedURLException;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.SmbConstants;
import org.codelibs.jcifs.smb.SmbFileHandle;
import org.codelibs.jcifs.smb.SmbRandomAccess;
import org.codelibs.jcifs.smb.internal.fscc.FileEndOfFileInformation;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndXResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWrite;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWriteAndX;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWriteAndXResponse;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComWriteResponse;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2SetFileInformation;
import org.codelibs.jcifs.smb.internal.smb1.trans2.Trans2SetFileInformationResponse;
import org.codelibs.jcifs.smb.internal.smb2.info.Smb2SetInfoRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2ReadRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2ReadResponse;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteRequest;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2WriteResponse;
import org.codelibs.jcifs.smb.internal.smb2.lock.Smb2Lock;
import org.codelibs.jcifs.smb.internal.smb2.lock.Smb2LockRequest;
import org.codelibs.jcifs.smb.util.Encdec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Random access file implementation for SMB resources.
 * Provides random read/write access to SMB files with support for seeking and positioning.
 *
 */
public class SmbRandomAccessFile implements SmbRandomAccess {

    private static final Logger log = LoggerFactory.getLogger(SmbRandomAccessFile.class);
    private static final int WRITE_OPTIONS = 0x0842;

    private final SmbFile file;
    private long fp;
    private int openFlags, access = 0, readSize, writeSize, options = 0;
    private final byte[] tmp = new byte[8];
    private SmbComWriteAndXResponse write_andx_resp = null;

    private boolean largeReadX;
    private final boolean unsharedFile;

    private SmbFileHandleImpl handle;

    private final int sharing;

    /**
     * Instantiate a random access file from URL
     *
     * @param url the SMB URL of the file to access
     * @param mode the access mode ("r" for read-only, "rw" for read-write)
     * @param sharing the sharing flags for file access
     * @param tc the CIFS context to use for the connection
     * @throws SmbException if an SMB error occurs
     * @throws MalformedURLException if the URL is malformed
     */
    @SuppressWarnings("resource")
    public SmbRandomAccessFile(final String url, final String mode, final int sharing, final CIFSContext tc)
            throws SmbException, MalformedURLException {
        this(new SmbFile(url, tc), mode, sharing, true);
    }

    /**
     * Instantiate a random access file from a {@link SmbFile}
     *
     * @param file the SmbFile to access
     * @param mode the access mode ("r" for read-only, "rw" for read-write)
     * @throws SmbException if an SMB error occurs
     */
    public SmbRandomAccessFile(final SmbFile file, final String mode) throws SmbException {
        this(file, mode, SmbConstants.DEFAULT_SHARING, false);
    }

    /**
     * Instantiate a random access file from a {@link SmbFile}
     *
     * @param file
     * @param mode
     * @throws SmbException
     */
    SmbRandomAccessFile(final SmbFile file, final String mode, final int sharing, final boolean unsharedFile) throws SmbException {
        this.file = file;
        this.sharing = sharing;
        this.unsharedFile = unsharedFile;

        try (SmbTreeHandleInternal th = this.file.ensureTreeConnected()) {
            if (mode.equals("r")) {
                // Deliberately no O_CREAT: it becomes FILE_OPEN_IF, so opening for reading would bring a missing
                // file into existence as an empty one instead of failing.
                this.openFlags = SmbConstants.O_RDONLY;
                this.access = SmbConstants.FILE_READ_DATA;
            } else if (mode.equals("rw")) {
                this.openFlags = SmbConstants.O_CREAT | SmbConstants.O_RDWR | SmbConstants.O_APPEND;
                this.write_andx_resp = new SmbComWriteAndXResponse(th.getConfig());
                this.options = WRITE_OPTIONS;
                this.access = SmbConstants.FILE_READ_DATA | SmbConstants.FILE_WRITE_DATA;
            } else {
                throw new IllegalArgumentException("Invalid mode");
            }

            try (SmbFileHandle h = ensureOpen()) {}
            // The file is open by now, so a reopen after a dropped connection must not create it again: that would
            // resurrect a file deleted in the meantime rather than failing, and ensureOpen() replays these flags as
            // they stand.
            this.openFlags &= ~SmbConstants.O_CREAT;
            this.readSize = th.getReceiveBufferSize() - 70;
            this.writeSize = th.getSendBufferSize() - 70;

            if (th.hasCapability(SmbConstants.CAP_LARGE_READX)) {
                this.largeReadX = true;
                // The SMB1 decoder uses 16-bit frame and data lengths even for unsigned replies.
                this.readSize = Math.min(th.getConfig().getReceiveBufferSize() - 70, 0xFFFF - 70);
            }

            // there seems to be a bug with some servers that causes corruption if using signatures + CAP_LARGE_WRITE
            if (th.hasCapability(SmbConstants.CAP_LARGE_WRITEX) && !th.areSignaturesActive()) {
                this.writeSize = Math.min(th.getConfig().getSendBufferSize() - 70, 0xFFFF - 70);
            }

            this.fp = 0L;
        } catch (final CIFSException e) {
            throw SmbException.wrap(e);
        }
    }

    /**
     * @return
     * @throws SmbException
     */
    synchronized SmbFileHandleImpl ensureOpen() throws CIFSException {
        // ensure file is open
        if (this.handle == null || !this.handle.isValid()) {
            // one extra acquire to keep this open till the stream is released
            this.handle =
                    this.file.openUnshared(this.openFlags, this.access, this.sharing, SmbConstants.ATTR_NORMAL, this.options).acquire();
            return this.handle;
        }
        return this.handle.acquire();
    }

    /**
     * Ensures that the file descriptor is openend
     *
     * @throws CIFSException if an error occurs opening the file
     */
    public void open() throws CIFSException {
        try (SmbFileHandleImpl fh = ensureOpen()) {}
    }

    @Override
    public void lock(final long position, final long size, final boolean shared) throws SmbException {
        sendLock(new Smb2Lock(position, size, shared ? Smb2Lock.SMB2_LOCKFLAG_SHARED_LOCK : Smb2Lock.SMB2_LOCKFLAG_EXCLUSIVE_LOCK));
    }

    @Override
    public boolean tryLock(final long position, final long size, final boolean shared) throws SmbException {
        final int type = shared ? Smb2Lock.SMB2_LOCKFLAG_SHARED_LOCK : Smb2Lock.SMB2_LOCKFLAG_EXCLUSIVE_LOCK;
        try {
            sendLock(new Smb2Lock(position, size, type | Smb2Lock.SMB2_LOCKFLAG_FAIL_IMMEDIATELY));
            return true;
        } catch (final SmbException e) {
            // A server that will not grant a lock asked to fail immediately answers STATUS_LOCK_NOT_GRANTED, and
            // some answer STATUS_FILE_LOCK_CONFLICT instead. Either way the range is held by someone else, which is
            // the answer this method exists to return rather than a failure to raise.
            if (e.getNtStatus() == 0xC0000055 || e.getNtStatus() == 0xC0000054) {
                log.debug("Range is already locked", e);
                return false;
            }
            throw e;
        }
    }

    @Override
    public void unlock(final long position, final long size) throws SmbException {
        sendLock(new Smb2Lock(position, size, Smb2Lock.SMB2_LOCKFLAG_UNLOCK));
    }

    /**
     * Sends a single lock element against the open file.
     *
     * @param lock
     *            the range and flags to send
     * @throws SmbException if the request fails, or the connection is not SMB2
     */
    private void sendLock(final Smb2Lock lock) throws SmbException {
        try (SmbFileHandleImpl fh = ensureOpen(); SmbTreeHandleImpl th = fh.getTree()) {
            if (!th.isSMB2()) {
                // SMB1 has LOCKING_ANDX, but this client only ever builds it to decode an inbound oplock break and
                // has no outbound lock path at all, so there is nothing to fall back to here.
                throw new SmbUnsupportedOperationException("Byte range locking requires SMB2 or later");
            }
            th.send(new Smb2LockRequest(th.getConfig(), fh.getFileId(), new Smb2Lock[] { lock }), RequestParam.NO_RETRY);
        } catch (final CIFSException e) {
            throw SmbException.wrap(e);
        }
    }

    @Override
    public synchronized void close() throws SmbException {
        try {
            if (this.handle != null) {
                try {
                    this.handle.close();
                } catch (final CIFSException e) {
                    throw SmbException.wrap(e);
                }
                this.handle = null;
            }
        } finally {
            this.file.clearAttributeCache();
            if (this.unsharedFile) {
                this.file.close();
            }
        }
    }

    @Override
    public int read() throws SmbException {
        if (read(this.tmp, 0, 1) == -1) {
            return -1;
        }
        return this.tmp[0] & 0xFF;
    }

    @Override
    public int read(final byte b[]) throws SmbException {
        return read(b, 0, b.length);
    }

    @Override
    public int read(final byte b[], int off, int len) throws SmbException {
        if (len <= 0) {
            return 0;
        }
        final long start = this.fp;

        try (SmbFileHandleImpl fh = ensureOpen(); SmbTreeHandleImpl th = fh.getTree()) {

            int r, n;
            final SmbComReadAndXResponse response = new SmbComReadAndXResponse(th.getConfig(), b, off);
            do {
                r = len > this.readSize ? this.readSize : len;

                if (th.isSMB2()) {
                    final Smb2ReadRequest request = new Smb2ReadRequest(th.getConfig(), fh.getFileId(), b, off);
                    request.setOffset(this.fp);
                    request.setReadLength(r);
                    request.setAllowCreditAdjustment(this.file.getType() == SmbConstants.TYPE_FILESYSTEM);
                    request.setRemainingBytes(len - r);
                    if (th.isCompressionNegotiated()) {
                        request.setReadFlags(Smb2ReadRequest.SMB2_READFLAG_REQUEST_COMPRESSED);
                    }
                    try {
                        final Smb2ReadResponse resp = th.send(request, RequestParam.NO_RETRY);
                        n = resp.getDataLength();
                    } catch (final SmbException e) {
                        if (e.getNtStatus() != 0xC0000011) {
                            throw e;
                        }
                        log.debug("Reached end of file", e);
                        n = -1;
                    }
                    // the transport may have shortened the request to fit the credit window
                    r = request.getReadLength();
                } else {
                    final SmbComReadAndX request = new SmbComReadAndX(th.getConfig(), fh.getFid(), this.fp, r, null);
                    if (this.largeReadX) {
                        request.setMaxCount(r & 0xFFFF);
                        request.setOpenTimeout(r >> 16 & 0xFFFF);
                    }

                    try {
                        th.send(request, response, RequestParam.NO_RETRY);
                        n = response.getDataLength();
                    } catch (final CIFSException e) {
                        throw SmbException.wrap(e);
                    }
                }
                if (n <= 0) {
                    return (int) (this.fp - start > 0L ? this.fp - start : -1);
                }
                this.fp += n;
                len -= n;
                off += n;
                response.adjustOffset(n);
            } while (len > 0 && n == r);

            return (int) (this.fp - start);
        } catch (final CIFSException e) {
            throw SmbException.wrap(e);
        }
    }

    @Override
    public final void readFully(final byte b[]) throws SmbException {
        readFully(b, 0, b.length);
    }

    @Override
    public final void readFully(final byte b[], final int off, final int len) throws SmbException {
        int n = 0, count;

        do {
            count = this.read(b, off + n, len - n);
            if (count < 0) {
                throw new SmbEndOfFileException();
            }
            n += count;
        } while (n < len);
    }

    @Override
    public int skipBytes(final int n) throws SmbException {
        if (n > 0) {
            this.fp += n;
            return n;
        }
        return 0;
    }

    @Override
    public void write(final int b) throws SmbException {
        this.tmp[0] = (byte) b;
        write(this.tmp, 0, 1);
    }

    @Override
    public void write(final byte b[]) throws SmbException {
        write(b, 0, b.length);
    }

    @Override
    public void write(final byte b[], int off, int len) throws SmbException {
        if (len <= 0) {
            return;
        }

        // ensure file is open
        try (SmbFileHandleImpl fh = ensureOpen(); SmbTreeHandleImpl th = fh.getTree()) {
            int w;
            do {
                w = len > this.writeSize ? this.writeSize : len;
                long cnt;

                if (th.isSMB2()) {
                    final Smb2WriteRequest request = new Smb2WriteRequest(th.getConfig(), fh.getFileId());
                    request.setOffset(this.fp);
                    request.setAllowCreditAdjustment(this.file.getType() == SmbConstants.TYPE_FILESYSTEM);
                    request.setRemainingBytes(len - w);
                    request.setData(b, off, w);
                    final Smb2WriteResponse resp = th.send(request, RequestParam.NO_RETRY);
                    cnt = resp.getCount();
                } else {
                    final SmbComWriteAndX request = new SmbComWriteAndX(th.getConfig(), fh.getFid(), this.fp, len - w, b, off, w, null);
                    th.send(request, this.write_andx_resp, RequestParam.NO_RETRY);
                    cnt = this.write_andx_resp.getCount();
                }

                if (cnt <= 0) {
                    throw new SmbException("Server returned zero-length write while " + len + " bytes remained");
                }
                this.fp += cnt;
                len -= cnt;
                off += cnt;
            } while (len > 0);
        } catch (final CIFSException e) {
            throw SmbException.wrap(e);
        } finally {
            // as in setLength: length() must not go on answering with the size the file had before
            this.file.clearAttributeCache();
        }
    }

    @Override
    public long getFilePointer() {
        return this.fp;
    }

    @Override
    public void seek(final long pos) {
        this.fp = pos;
    }

    @Override
    public long length() throws SmbException {
        return this.file.length();
    }

    @Override
    public void setLength(final long newLength) throws SmbException {
        try (SmbFileHandleImpl fh = ensureOpen(); SmbTreeHandleImpl th = fh.getTree()) {
            if (th.isSMB2()) {
                final Smb2SetInfoRequest req = new Smb2SetInfoRequest(th.getConfig(), fh.getFileId());
                req.setFileInformation(new FileEndOfFileInformation(newLength));
                th.send(req, RequestParam.NO_RETRY);
            } else if (th.hasCapability(SmbConstants.CAP_NT_SMBS)) {
                th.send(new Trans2SetFileInformation(th.getConfig(), fh.getFid(), new FileEndOfFileInformation(newLength)),
                        new Trans2SetFileInformationResponse(th.getConfig()), RequestParam.NO_RETRY);
            } else {
                // this is the original, COM_WRITE allows truncation but no 64 bit offsets
                if (newLength > 0xFFFFFFFFL) {
                    throw new SmbException("The server cannot set a file length of more than 32 bits");
                }
                final SmbComWriteResponse rsp = new SmbComWriteResponse(th.getConfig());
                th.send(new SmbComWrite(th.getConfig(), fh.getFid(), (int) (newLength & 0xFFFFFFFFL), 0, this.tmp, 0, 0), rsp,
                        RequestParam.NO_RETRY);
            }
            // length() asks the resource, which serves the size from a cache that
            // this request has just made wrong. Without this the handle keeps
            // reporting the length the file had before it was resized, for as long
            // as the attribute cache lives.
            this.file.clearAttributeCache();
        } catch (final CIFSException e) {
            throw SmbException.wrap(e);
        }
    }

    @Override
    public final boolean readBoolean() throws SmbException {
        if (read(this.tmp, 0, 1) < 0) {
            throw new SmbEndOfFileException();
        }
        return this.tmp[0] != (byte) 0x00;
    }

    @Override
    public final byte readByte() throws SmbException {
        if (read(this.tmp, 0, 1) < 0) {
            throw new SmbEndOfFileException();
        }
        return this.tmp[0];
    }

    @Override
    public final int readUnsignedByte() throws SmbException {
        if (read(this.tmp, 0, 1) < 0) {
            throw new SmbEndOfFileException();
        }
        return this.tmp[0] & 0xFF;
    }

    @Override
    public final short readShort() throws SmbException {
        readFully(this.tmp, 0, 2);
        return Encdec.dec_uint16be(this.tmp, 0);
    }

    @Override
    public final int readUnsignedShort() throws SmbException {
        readFully(this.tmp, 0, 2);
        return Encdec.dec_uint16be(this.tmp, 0) & 0xFFFF;
    }

    @Override
    public final char readChar() throws SmbException {
        readFully(this.tmp, 0, 2);
        return (char) Encdec.dec_uint16be(this.tmp, 0);
    }

    @Override
    public final int readInt() throws SmbException {
        readFully(this.tmp, 0, 4);
        return Encdec.dec_uint32be(this.tmp, 0);
    }

    @Override
    public final long readLong() throws SmbException {
        readFully(this.tmp, 0, 8);
        return Encdec.dec_uint64be(this.tmp, 0);
    }

    @Override
    public final float readFloat() throws SmbException {
        readFully(this.tmp, 0, 4);
        return Encdec.dec_floatbe(this.tmp, 0);
    }

    @Override
    public final double readDouble() throws SmbException {
        readFully(this.tmp, 0, 8);
        return Encdec.dec_doublebe(this.tmp, 0);
    }

    @Override
    public final String readLine() throws SmbException {
        final StringBuilder input = new StringBuilder();
        int c = -1;
        boolean eol = false;

        while (!eol) {
            switch (c = read()) {
            case -1:
            case '\n':
                eol = true;
                break;
            case '\r':
                eol = true;
                final long cur = this.fp;
                if (read() != '\n') {
                    this.fp = cur;
                }
                break;
            default:
                input.append((char) c);
                break;
            }
        }

        if (c == -1 && input.length() == 0) {
            return null;
        }

        return input.toString();
    }

    @Override
    public final String readUTF() throws SmbException {
        final int size = readUnsignedShort();
        final byte[] b = new byte[size];
        readFully(b, 0, size);
        try {
            return Encdec.dec_utf8(b, 0, size);
        } catch (final IOException ioe) {
            throw new SmbException("", ioe);
        }
    }

    @Override
    public final void writeBoolean(final boolean v) throws SmbException {
        this.tmp[0] = (byte) (v ? 1 : 0);
        write(this.tmp, 0, 1);
    }

    @Override
    public final void writeByte(final int v) throws SmbException {
        this.tmp[0] = (byte) v;
        write(this.tmp, 0, 1);
    }

    @Override
    public final void writeShort(final int v) throws SmbException {
        Encdec.enc_uint16be((short) v, this.tmp, 0);
        write(this.tmp, 0, 2);
    }

    @Override
    public final void writeChar(final int v) throws SmbException {
        Encdec.enc_uint16be((short) v, this.tmp, 0);
        write(this.tmp, 0, 2);
    }

    @Override
    public final void writeInt(final int v) throws SmbException {
        Encdec.enc_uint32be(v, this.tmp, 0);
        write(this.tmp, 0, 4);
    }

    @Override
    public final void writeLong(final long v) throws SmbException {
        Encdec.enc_uint64be(v, this.tmp, 0);
        write(this.tmp, 0, 8);
    }

    @Override
    public final void writeFloat(final float v) throws SmbException {
        Encdec.enc_floatbe(v, this.tmp, 0);
        write(this.tmp, 0, 4);
    }

    @Override
    public final void writeDouble(final double v) throws SmbException {
        Encdec.enc_doublebe(v, this.tmp, 0);
        write(this.tmp, 0, 8);
    }

    @Override
    public final void writeBytes(final String s) throws SmbException {
        final byte[] b = s.getBytes();
        write(b, 0, b.length);
    }

    @Override
    public final void writeChars(final String s) throws SmbException {
        final int clen = s.length();
        final int blen = 2 * clen;
        final byte[] b = new byte[blen];
        final char[] c = new char[clen];
        s.getChars(0, clen, c, 0);
        for (int i = 0, j = 0; i < clen; i++) {
            b[j] = (byte) (c[i] >>> 8);
            j++;
            b[j++] = (byte) (c[i] >>> 0);
        }
        write(b, 0, blen);
    }

    @Override
    public final void writeUTF(final String str) throws SmbException {
        final int len = str.length();
        int ch, size = 0;
        byte[] dst;

        for (int i = 0; i < len; i++) {
            ch = str.charAt(i);
            size += ch >= 0x0001 && ch <= 0x007F ? 1 : ch > 0x07FF ? 3 : 2;
        }
        if (size > 0xFFFF) {
            throw new SmbException("String too long for writeUTF: " + size + " bytes");
        }
        dst = new byte[size];
        writeShort(size);
        Encdec.enc_utf8(str, dst, 0, size);
        write(dst, 0, size);
    }

}
