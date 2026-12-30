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
package org.codelibs.jcifs.smb.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Logon with NTLMSSP sent without a SPNEGO wrapper.
 *
 * <p>
 * The server then answers the last SESSION_SETUP with success and an empty
 * security buffer, where a SPNEGO logon gets an accept-completed token from the
 * same server. That reply is still signed, so it has to be measured correctly
 * for the signature to verify.
 * </p>
 */
class RawNtlmIT extends AbstractSmbIT {

    private static final Logger log = LoggerFactory.getLogger(RawNtlmIT.class);

    @Test
    @DisplayName("a raw NTLM logon accepts the final reply without a token")
    void rawNtlmLogonWorks() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.useRawNTLM", "true");
        final CIFSContext context = server().context(props);
        final List<Integer> finalTokenLengths = Collections.synchronizedList(new ArrayList<>());
        SmbFile dir = null;
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.inspectMessages((fromServer, message) -> recordFinalToken(fromServer, message, finalTokenLengths));
            dir = createWorkDir(server().context(), server().share());
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/" + dir.getName() + "raw.txt";
            try (SmbFile file = new SmbFile(url, context)) {
                try (OutputStream out = file.getOutputStream()) {
                    out.write("raw ntlm".getBytes(StandardCharsets.UTF_8));
                }
                try (InputStream in = file.getInputStream()) {
                    assertEquals("raw ntlm", new String(in.readAllBytes(), StandardCharsets.UTF_8));
                }
            }
        } finally {
            deleteQuietly(dir);
        }

        // Without this the test would still pass against a server that sends a token after all
        assertFalse(finalTokenLengths.isEmpty(), "no successful SESSION_SETUP was seen");
        assertEquals(Collections.nCopies(finalTokenLengths.size(), 0), new ArrayList<>(finalTokenLengths));
    }

    private static void recordFinalToken(final boolean fromServer, final byte[] message, final List<Integer> lengths) {
        final ByteBuffer reply = ByteBuffer.wrap(message).order(ByteOrder.LITTLE_ENDIAN);
        // An SMB2 SESSION_SETUP response with STATUS_SUCCESS
        if (fromServer && message.length >= 72 && message[0] == (byte) 0xFE && reply.getShort(12) == 1 && reply.getInt(8) == 0) {
            final int offset = reply.getShort(68) & 0xFFFF;
            final int length = reply.getShort(70) & 0xFFFF;
            log.info("Final SESSION_SETUP security buffer offset={} length={}", offset, length);
            lengths.add(length);
        }
    }
}
