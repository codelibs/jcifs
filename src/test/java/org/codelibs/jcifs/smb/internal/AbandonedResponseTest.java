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
package org.codelibs.jcifs.smb.internal;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.lang.reflect.Method;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.Configuration;
import org.codelibs.jcifs.smb.config.PropertyConfiguration;
import org.codelibs.jcifs.smb.internal.smb1.com.SmbComReadAndXResponse;
import org.codelibs.jcifs.smb.internal.smb1.trans.TransCallNamedPipeResponse;
import org.codelibs.jcifs.smb.internal.smb1.trans.TransTransactNamedPipeResponse;
import org.codelibs.jcifs.smb.internal.smb2.io.Smb2ReadResponse;
import org.codelibs.jcifs.smb.internal.smb2.ioctl.Smb2IoctlResponse;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.codelibs.jcifs.smb.util.transport.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Every reply that fills an array of its caller leaves it alone once the caller has stopped waiting, because the caller
 * may be using the array for something else by then, or have returned it to a buffer cache.
 */
class AbandonedResponseTest {

    private static final byte[] DATA = { 1, 2, 3, 4 };

    @ParameterizedTest(name = "abandoned={0}")
    @ValueSource(booleans = { false, true })
    @DisplayName("SMB2 READ")
    void smb2Read(final boolean abandoned) throws Exception {
        final byte[] out = new byte[DATA.length];
        final Smb2ReadResponse response = new Smb2ReadResponse(config(), out, 0);
        final byte[] reply = new byte[96];
        SMBUtil.writeInt2(17, reply, 64);
        reply[66] = 80; // data offset
        SMBUtil.writeInt4(DATA.length, reply, 68);
        System.arraycopy(DATA, 0, reply, 80, DATA.length);

        abandon(response, abandoned);
        invoke(response, "readBytesWireFormat", reply, 64);

        assertFilled(abandoned, out);
    }

    @ParameterizedTest(name = "abandoned={0}")
    @ValueSource(booleans = { false, true })
    @DisplayName("SMB2 IOCTL, which carries a pipe transceive")
    void smb2Ioctl(final boolean abandoned) throws Exception {
        final byte[] out = new byte[DATA.length];
        final Smb2IoctlResponse response = new Smb2IoctlResponse(config(), out);
        final byte[] reply = new byte[128];
        SMBUtil.writeInt2(49, reply, 64);
        SMBUtil.writeInt4(112, reply, 96); // output offset
        SMBUtil.writeInt4(DATA.length, reply, 100);
        System.arraycopy(DATA, 0, reply, 112, DATA.length);

        abandon(response, abandoned);
        invoke(response, "readBytesWireFormat", reply, 64);

        assertFilled(abandoned, out);
    }

    @ParameterizedTest(name = "abandoned={0}")
    @ValueSource(booleans = { false, true })
    @DisplayName("SMB1 READ_ANDX")
    void smb1Read(final boolean abandoned) throws Exception {
        final byte[] out = new byte[DATA.length];
        final SmbComReadAndXResponse response = new SmbComReadAndXResponse(config(), out, 0);
        final byte[] words = new byte[24];
        SMBUtil.writeInt2(DATA.length, words, 6);
        invoke(response, "readParameterWordsWireFormat", words, 0);

        abandon(response, abandoned);
        response.copyData(DATA, 0);

        assertFilled(abandoned, out);
    }

    @ParameterizedTest(name = "abandoned={0}")
    @ValueSource(booleans = { false, true })
    @DisplayName("SMB1 TransactNamedPipe")
    void transactNamedPipe(final boolean abandoned) throws Exception {
        final byte[] out = new byte[DATA.length];
        final TransTransactNamedPipeResponse response = new TransTransactNamedPipeResponse(config(), out);

        abandon(response, abandoned);
        invoke(response, "readDataWireFormat", DATA, 0, DATA.length);

        assertFilled(abandoned, out);
    }

    @ParameterizedTest(name = "abandoned={0}")
    @ValueSource(booleans = { false, true })
    @DisplayName("SMB1 CallNamedPipe")
    void callNamedPipe(final boolean abandoned) throws Exception {
        final byte[] out = new byte[DATA.length];
        final TransCallNamedPipeResponse response = new TransCallNamedPipeResponse(config(), out);

        abandon(response, abandoned);
        invoke(response, "readDataWireFormat", DATA, 0, DATA.length);

        assertFilled(abandoned, out);
    }

    private static Configuration config() throws CIFSException {
        return new PropertyConfiguration(new Properties());
    }

    private static void abandon(final Response response, final boolean abandoned) {
        if (abandoned) {
            response.abandon();
        }
    }

    /** The decoders are protected and in different packages, so they are reached reflectively. */
    private static void invoke(final Object response, final String name, final Object... args) throws Exception {
        for (final Method method : response.getClass().getDeclaredMethods()) {
            if (method.getName().equals(name) && method.getParameterCount() == args.length) {
                method.setAccessible(true);
                method.invoke(response, args);
                return;
            }
        }
        throw new NoSuchMethodException(name);
    }

    private static void assertFilled(final boolean abandoned, final byte[] out) {
        assertArrayEquals(abandoned ? new byte[DATA.length] : DATA, out);
    }
}
