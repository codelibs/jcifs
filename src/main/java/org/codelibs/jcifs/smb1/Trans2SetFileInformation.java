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

package org.codelibs.jcifs.smb1;

class Trans2SetFileInformation extends SmbComTransaction {

    static final int SMB_FILE_BASIC_INFO = 0x101;
    static final int SMB_FILE_END_OF_FILE_INFO = 0x104;

    private final int fid;
    private final int level;
    private final int attributes;
    private final long createTime, lastWriteTime;
    private final long endOfFile;

    Trans2SetFileInformation(final int fid, final int attributes, final long createTime, final long lastWriteTime) {
        this(fid, SMB_FILE_BASIC_INFO, attributes, createTime, lastWriteTime, 0L);
    }

    /** Sets the length of the file. */
    Trans2SetFileInformation(final int fid, final long endOfFile) {
        this(fid, SMB_FILE_END_OF_FILE_INFO, 0, 0L, 0L, endOfFile);
    }

    private Trans2SetFileInformation(final int fid, final int level, final int attributes, final long createTime, final long lastWriteTime,
            final long endOfFile) {
        this.fid = fid;
        this.level = level;
        this.attributes = attributes;
        this.createTime = createTime;
        this.lastWriteTime = lastWriteTime;
        this.endOfFile = endOfFile;
        command = SMB_COM_TRANSACTION2;
        subCommand = TRANS2_SET_FILE_INFORMATION;
        maxParameterCount = 6;
        maxDataCount = 0;
        maxSetupCount = (byte) 0x00;
    }

    @Override
    int writeSetupWireFormat(final byte[] dst, int dstIndex) {
        dst[dstIndex] = subCommand;
        dstIndex++;
        dst[dstIndex++] = (byte) 0x00;
        return 2;
    }

    @Override
    int writeParametersWireFormat(final byte[] dst, int dstIndex) {
        final int start = dstIndex;

        writeInt2(fid, dst, dstIndex);
        dstIndex += 2;
        writeInt2(level, dst, dstIndex);
        dstIndex += 2;
        writeInt2(0, dst, dstIndex);
        dstIndex += 2;

        return dstIndex - start;
    }

    @Override
    int writeDataWireFormat(final byte[] dst, int dstIndex) {
        final int start = dstIndex;

        if (level == SMB_FILE_END_OF_FILE_INFO) {
            writeInt8(endOfFile, dst, dstIndex);
            return 8;
        }

        writeTime(createTime, dst, dstIndex);
        dstIndex += 8;
        writeInt8(0L, dst, dstIndex);
        dstIndex += 8;
        writeTime(lastWriteTime, dst, dstIndex);
        dstIndex += 8;
        writeInt8(0L, dst, dstIndex);
        dstIndex += 8;
        /* Samba 2.2.7 needs ATTR_NORMAL
         */
        writeInt2(0x80 | attributes, dst, dstIndex);
        dstIndex += 2;
        /* 6 zeros observed with NT */
        writeInt8(0L, dst, dstIndex);
        dstIndex += 6;

        /* Also observed 4 byte alignment but we stick
         * with the default for jCIFS which is 2 */

        return dstIndex - start;
    }

    @Override
    int readSetupWireFormat(final byte[] buffer, final int bufferIndex, final int len) {
        return 0;
    }

    @Override
    int readParametersWireFormat(final byte[] buffer, final int bufferIndex, final int len) {
        return 0;
    }

    @Override
    int readDataWireFormat(final byte[] buffer, final int bufferIndex, final int len) {
        return 0;
    }

    @Override
    public String toString() {
        return ("Trans2SetFileInformation[" + super.toString() + ",fid=" + fid + "]");
    }
}
