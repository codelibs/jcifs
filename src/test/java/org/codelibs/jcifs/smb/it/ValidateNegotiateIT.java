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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.impl.SMBProtocolDowngradeException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * SMB 3.0 and 3.0.2 negotiate validation (MS-SMB2 3.2.5.5) against a real server.
 *
 * <p>
 * A connection succeeding says nothing about whether the validation happened, so a relay watches the messages: it
 * records each FSCTL_VALIDATE_NEGOTIATE_INFO request with the server's answer to it, and can alter the server's
 * NEGOTIATE response, which nothing but the validation would notice.
 * </p>
 */
class ValidateNegotiateIT extends AbstractSmbIT {

    private static final int COMMAND_NEGOTIATE = 0x00;
    private static final int COMMAND_IOCTL = 0x0B;
    private static final int FSCTL_VALIDATE_NEGOTIATE_INFO = 0x00140204;
    private static final int STATUS_PENDING = 0x103;

    private final List<SmbFile> workDirs = new ArrayList<>();

    @AfterEach
    void removeWorkDirs() {
        this.workDirs.forEach(this::deleteQuietly);
    }

    /** What the relay saw of the validation, and what it was asked to alter. */
    private static final class Validations {

        private final Set<Long> outstanding = ConcurrentHashMap.newKeySet();
        private final List<Integer> answers = Collections.synchronizedList(new ArrayList<>());
        private volatile boolean alterServerGuid;

        void accept(final boolean fromServer, final byte[] message) {
            if (message.length < 64 || message[0] != (byte) 0xFE) {
                return;
            }
            final ByteBuffer smb = ByteBuffer.wrap(message).order(ByteOrder.LITTLE_ENDIAN);
            int offset = 0;
            while (true) {
                final int command = smb.getShort(offset + 12);
                final long messageId = smb.getLong(offset + 24);
                if (!fromServer) {
                    if (command == COMMAND_IOCTL && smb.getInt(offset + 68) == FSCTL_VALIDATE_NEGOTIATE_INFO) {
                        this.outstanding.add(messageId);
                    }
                } else if (command == COMMAND_NEGOTIATE && this.alterServerGuid) {
                    message[offset + 64 + 8] ^= 1;
                } else if (command == COMMAND_IOCTL && smb.getInt(offset + 8) != STATUS_PENDING && this.outstanding.remove(messageId)) {
                    this.answers.add(smb.getInt(offset + 8));
                }
                final int next = smb.getInt(offset + 20);
                if (next == 0) {
                    return;
                }
                offset += next;
            }
        }

        void assertAllAccepted() {
            assertFalse(this.answers.isEmpty(), "no negotiate validation was sent");
            assertEquals(Collections.nCopies(this.answers.size(), 0), new ArrayList<>(this.answers), "the server refused a validation");
            assertTrue(this.outstanding.isEmpty(), "a validation was not answered");
        }

        void assertNone() {
            assertTrue(this.answers.isEmpty() && this.outstanding.isEmpty(), "negotiate validation should not have been sent");
        }
    }

    private static TcpRelay watchedRelay(final Validations validations) throws Exception {
        final TcpRelay relay = TcpRelay.to(server().host(), server().port());
        relay.inspectMessages(validations::accept);
        return relay;
    }

    private CIFSContext context(final DialectVersion min, final DialectVersion max, final Properties extra) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.validateNegotiate", "true");
        props.putAll(extra);
        props.setProperty("jcifs.client.minVersion", min.name());
        props.setProperty("jcifs.client.maxVersion", max.name());
        return server().context(props);
    }

    private static String url(final TcpRelay relay, final String share) {
        return "smb://" + relay.host() + ":" + relay.port() + "/" + share + "/";
    }

    private void roundTrip(final CIFSContext context, final TcpRelay relay, final String share) throws Exception {
        final SmbFile workDir = createWorkDir(context, share);
        this.workDirs.add(workDir);
        try (SmbFile file = new SmbFile(url(relay, share) + workDir.getName() + "validated.txt", context)) {
            try (var out = file.getOutputStream()) {
                out.write("validated".getBytes(StandardCharsets.UTF_8));
            }
            try (InputStream in = file.getInputStream()) {
                assertEquals("validated", new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
        }
    }

    /**
     * The client's NEGOTIATE differs with how it is reached: after an SMB1 multi-protocol request it takes the
     * server's signing requirement into its security mode, on its own it does not. The server drops the connection if
     * the validation claims anything but what was sent.
     */
    @ParameterizedTest(name = "{0} to {1}, SMB2 only {2}, signing enforced {3}")
    @CsvSource({ "SMB300,SMB300,false,false", "SMB302,SMB302,false,false", "SMB302,SMB302,false,true", "SMB202,SMB302,false,false",
            "SMB1,SMB302,false,false", "SMB300,SMB300,true,false", "SMB302,SMB302,true,false", "SMB302,SMB302,true,true",
            "SMB202,SMB302,true,false" })
    @DisplayName("the negotiation is validated and the server agrees with what the client says it sent")
    void negotiationIsValidated(final DialectVersion min, final DialectVersion max, final boolean smb2Only, final boolean signingEnforced)
            throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.useSMB2Negotiation", Boolean.toString(smb2Only));
        props.setProperty("jcifs.client.signingEnforced", Boolean.toString(signingEnforced));
        // Signing for IPC$, on by default, would otherwise set the security mode through the DFS lookup's connection
        props.setProperty("jcifs.client.ipcSigningEnforced", Boolean.toString(signingEnforced));
        final Validations validations = new Validations();
        try (TcpRelay relay = watchedRelay(validations)) {
            roundTrip(context(min, max, props), relay, server().share());
            validations.assertAllAccepted();
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DialectVersion.class, names = { "SMB300", "SMB302" })
    @DisplayName("listing shares, which connects to IPC$, is validated too")
    void shareListingIsValidated(final DialectVersion dialect) throws Exception {
        final Validations validations = new Validations();
        try (TcpRelay relay = watchedRelay(validations);
                SmbFile root =
                        new SmbFile("smb://" + relay.host() + ":" + relay.port() + "/", context(dialect, dialect, new Properties()))) {
            assertTrue(root.list().length > 0);
            validations.assertAllAccepted();
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DialectVersion.class, names = { "SMB300", "SMB302" })
    @DisplayName("a NEGOTIATE response altered on the way fails the connection")
    void alteredNegotiateResponseIsDetected(final DialectVersion dialect) throws Exception {
        assertDetected(dialect, new Properties(), server().share());
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DialectVersion.class, names = { "SMB300", "SMB302" })
    @DisplayName("the negotiation is validated over an encrypted connection")
    void encryptedConnectionIsValidated(final DialectVersion dialect) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.encryptionEnabled", "true");
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            roundTrip(context(dialect, dialect, props), relay, server().encryptedShare());
        }
        // The request cannot be seen inside a transform header, so only its effect shows it was made
        assertDetected(dialect, props, server().encryptedShare());
    }

    private void assertDetected(final DialectVersion dialect, final Properties props, final String share) throws Exception {
        final Validations validations = new Validations();
        validations.alterServerGuid = true;
        try (TcpRelay relay = watchedRelay(validations); SmbFile root = new SmbFile(url(relay, share), context(dialect, dialect, props))) {
            // Twice: a refused connection must not be left behind as a connected tree
            for (int attempt = 0; attempt < 2; attempt++) {
                final Exception e = assertThrows(Exception.class, root::list);
                Throwable cause = e;
                while (cause != null && !(cause instanceof SMBProtocolDowngradeException)) {
                    cause = cause.getCause();
                }
                assertTrue(cause != null, () -> "expected a downgrade failure, got " + e);
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DialectVersion.class, names = { "SMB202", "SMB210", "SMB311" })
    @DisplayName("other dialects send no validation")
    void otherDialectsAreNotValidated(final DialectVersion dialect) throws Exception {
        final Validations validations = new Validations();
        try (TcpRelay relay = watchedRelay(validations)) {
            roundTrip(context(dialect, dialect, new Properties()), relay, server().share());
            validations.assertNone();
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DialectVersion.class, names = { "SMB300", "SMB302" })
    @DisplayName("no validation is sent unless enabled")
    void validationIsOffByDefault(final DialectVersion dialect) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", dialect.name());
        props.setProperty("jcifs.client.maxVersion", dialect.name());
        final Validations validations = new Validations();
        try (TcpRelay relay = watchedRelay(validations)) {
            roundTrip(server().context(props), relay, server().share());
            validations.assertNone();
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DialectVersion.class, names = { "SMB300", "SMB302" })
    @DisplayName("requireSecureNegotiate=false sends no validation")
    void validationCanBeTurnedOff(final DialectVersion dialect) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.requireSecureNegotiate", "false");
        final Validations validations = new Validations();
        try (TcpRelay relay = watchedRelay(validations)) {
            roundTrip(context(dialect, dialect, props), relay, server().share());
            validations.assertNone();
        }
    }
}
