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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicInteger;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.internal.smb2.ServerMessageBlock2;
import org.codelibs.jcifs.smb.internal.util.SMBUtil;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Logons whose last SESSION_SETUP reports success with an empty security buffer.
 */
class EmptyFinalTokenIT extends AbstractSmbIT {

    private static final Logger log = LoggerFactory.getLogger(EmptyFinalTokenIT.class);

    /** Offsets in an SMB2 message of the flags and, in a SESSION_SETUP response, of the security buffer. */
    private static final int FLAGS = 16;
    private static final int SECURITY_BUFFER_OFFSET = 68;
    private static final int SECURITY_BUFFER_LENGTH = 70;

    // looks at SMB2 messages
    @RequiresDialect(DialectVersion.SMB202)
    @Test
    @DisplayName("a raw NTLM logon accepts the final reply without a token")
    void rawNtlmLogonWorks() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.useRawNTLM", "true");
        final CIFSContext context = server().context(props);
        final List<Integer> finalTokenLengths = Collections.synchronizedList(new ArrayList<>());
        SmbFile dir = null;
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.inspectMessages((fromServer, message) -> {
                if (isSuccessfulSessionSetup(fromServer, message)) {
                    log.info("Final SESSION_SETUP security buffer offset={} length={}", SMBUtil.readInt2(message, SECURITY_BUFFER_OFFSET),
                            SMBUtil.readInt2(message, SECURITY_BUFFER_LENGTH));
                    finalTokenLengths.add(SMBUtil.readInt2(message, SECURITY_BUFFER_LENGTH));
                }
            });
            dir = createWorkDir(server().context(), server().share());
            try (SmbFile file = new SmbFile(url(relay) + dir.getName() + "raw.txt", context)) {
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

    /**
     * The servers under test always send a final SPNEGO token, so the relay takes it away, leaving an offset of zero.
     * That changes a signed message: SMB 2.x clients accept the final reply unsigned, SMB 3 clients do not, so this
     * cannot be done above 2.1.
     */
    @ParameterizedTest
    @EnumSource(value = DialectVersion.class, names = { "SMB202", "SMB210" })
    @DisplayName("a SPNEGO logon completes when the final reply has no token")
    void spnegoLogonWithoutFinalTokenWorks(final DialectVersion dialect) throws Exception {
        final AtomicInteger removed = new AtomicInteger();
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.inspectMessages((fromServer, message) -> {
                if (isSuccessfulSessionSetup(fromServer, message)) {
                    SMBUtil.writeInt4(SMBUtil.readInt4(message, FLAGS) & ~ServerMessageBlock2.SMB2_FLAGS_SIGNED, message, FLAGS);
                    // Offset and length, two bytes each
                    SMBUtil.writeInt4(0, message, SECURITY_BUFFER_OFFSET);
                    removed.incrementAndGet();
                }
            });
            try (SmbFile share = new SmbFile(url(relay), contextFor(dialect))) {
                assertTrue(share.exists());
            }
        }
        assertTrue(removed.get() > 0, "no successful SESSION_SETUP was seen");
    }

    private static String url(final TcpRelay relay) {
        return "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
    }

    private static boolean isSuccessfulSessionSetup(final boolean fromServer, final byte[] message) {
        // Protocol id 0xFE 'SMB', then the status at offset 8 and the command, 1 for SESSION_SETUP, at 12
        return fromServer && message.length >= 72 && message[0] == (byte) 0xFE && SMBUtil.readInt2(message, 12) == 1
                && SMBUtil.readInt4(message, 8) == 0;
    }
}
