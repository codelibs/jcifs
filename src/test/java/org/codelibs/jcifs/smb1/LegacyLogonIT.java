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
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * {@link SmbSession#logon(UniAddress, int, NtlmPasswordAuthentication)} with good and refused credentials.
 */
@RequiresBackend(SmbBackend.SAMBA)
class LegacyLogonIT extends LegacySambaIT {

    @ParameterizedTest
    @ValueSource(strings = { DEFAULTS, SIGNED, NO_EXTENDED_SECURITY })
    @DisplayName("a refused password stays refused and does not spoil the connection for the right one")
    void refusedAndAcceptedPasswords(final String profile) throws Exception {
        runClient(Client.class, profile, List.of(), "passwords");
    }

    @ParameterizedTest
    @ValueSource(strings = { DEFAULTS, SIGNED, NO_EXTENDED_SECURITY })
    @DisplayName("two accounts log on over one connection and each keeps its own access")
    void twoAccountsShareAConnection(final String profile) throws Exception {
        runClient(Client.class, profile, List.of(), "twoAccounts", SmbServerResolver.secondaryUser());
    }

    @ParameterizedTest
    @ValueSource(strings = { DEFAULTS, SIGNED, NO_EXTENDED_SECURITY })
    @DisplayName("accounts whose names Java uppercases differently from the server can log on")
    void namesTheServerUppercasesItsOwnWayLogOn(final String profile) throws Exception {
        runClient(Client.class, profile, List.of(), "specialNames");
    }

    @ParameterizedTest
    @CsvSource({ "defaults, share", "signed, share", "no-extended-security, share" })
    @DisplayName("with a logon share the password is still checked")
    void logonShareChecksThePassword(final String profile, final String share) throws Exception {
        runClient(Client.class, profile, List.of("-Djcifs.client.logonShare=" + share), "passwords");
    }

    @ParameterizedTest
    @ValueSource(strings = { DEFAULTS, NO_EXTENDED_SECURITY })
    @DisplayName("the logon fails for an account the logon share does not admit")
    void logonShareAdmitsOnlyItsAccounts(final String profile) throws Exception {
        runClient(Client.class, profile, List.of("-Djcifs.client.logonShare=testuser2private"), "notAdmitted",
                SmbServerResolver.secondaryUser());
    }

    @Test
    @DisplayName("the logon fails when the logon share does not exist")
    void missingLogonShareFailsTheLogon() throws Exception {
        runClient(Client.class, DEFAULTS, List.of("-Djcifs.client.logonShare=no-such-share"), "noShare");
    }

    @Test
    @DisplayName("a logon is refused when its last reply was altered")
    void alteredLogonReplyIsRefused() throws Exception {
        runClient(Client.class, SIGNED, List.of(), "alteredReply", SmbServerResolver.secondaryUser());
    }

    /** The legacy client. */
    public static final class Client {

        private static final int SMB_COM_SESSION_SETUP_ANDX = 0x73;

        /**
         * @param args server, share, user, password, scenario and possibly a second user
         */
        public static void main(final String[] args) {
            try {
                final int colon = args[0].lastIndexOf(':');
                run(args[0], UniAddress.getByName(args[0].substring(0, colon)), Integer.parseInt(args[0].substring(colon + 1)), args);
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }

        private static void run(final String server, final UniAddress dc, final int port, final String[] args) throws Exception {
            final String shareUrl = "smb1://" + server + "/" + args[1] + "/";
            final NtlmPasswordAuthentication good = new NtlmPasswordAuthentication("", args[2], args[3]);
            final NtlmPasswordAuthentication bad = new NtlmPasswordAuthentication("", args[2], args[3] + "x");

            switch (args[4]) {
            case "passwords" -> {
                assertThrows(SmbAuthException.class, () -> SmbSession.logon(dc, port, bad), "first refusal");
                assertThrows(SmbAuthException.class, () -> SmbSession.logon(dc, port, bad), "second refusal");
                SmbSession.logon(dc, port, good);
                // that it succeeded once does not speak for another password
                assertThrows(SmbAuthException.class, () -> SmbSession.logon(dc, port, bad), "refusal after a success");
                SmbSession.logon(dc, port, good);
                new SmbFile(shareUrl, good).list();
                assertThrows(SmbAuthException.class, () -> new SmbFile(shareUrl, bad).list(), "a file operation");
                new SmbFile(shareUrl, good).list();
            }
            case "twoAccounts" -> {
                final NtlmPasswordAuthentication other = new NtlmPasswordAuthentication("", args[5], args[3]);
                SmbSession.logon(dc, port, good);
                SmbSession.logon(dc, port, other);
                final String private2 = "smb1://" + server + "/testuser2private/";
                new SmbFile(private2, other).list();
                assertThrows(SmbAuthException.class, () -> new SmbFile(private2, good).list());
                new SmbFile(shareUrl, good).list();
                new SmbFile(private2, other).list();
            }
            case "specialNames" -> {
                for (final String name : List.of("u\u00df\u0131\u00b5", "u\u03c2")) {
                    final NtlmPasswordAuthentication auth = new NtlmPasswordAuthentication("", name, args[3]);
                    SmbSession.logon(dc, port, auth);
                    final String users = "smb1://" + server + "/users/";
                    assertTrue(new SmbFile(users, auth).exists(), name);
                    assertThrows(SmbAuthException.class,
                            () -> SmbSession.logon(dc, port, new NtlmPasswordAuthentication("", name, args[3] + "x")), name);
                }
            }
            case "notAdmitted" -> {
                assertThrows(SmbAuthException.class, () -> SmbSession.logon(dc, port, good));
                SmbSession.logon(dc, port, new NtlmPasswordAuthentication("", args[5], args[3]));
                assertThrows(SmbAuthException.class, () -> SmbSession.logon(dc, port, good), "after another account was admitted");
            }
            case "noShare" -> {
                final SmbException e = assertThrows(SmbException.class, () -> SmbSession.logon(dc, port, good));
                assertEquals(NtStatus.NT_STATUS_BAD_NETWORK_NAME, e.getNtStatus(), e.toString());
            }
            case "alteredReply" -> alteredReply(server, good, new NtlmPasswordAuthentication("", args[5], args[3]));
            default -> throw new IllegalArgumentException(args[4]);
            }
        }

        /**
         * The status of the reply that completes a logon is changed to the one a reply in the middle of a logon has, which
         * leaves its signature wrong.
         */
        private static void alteredReply(final String server, final NtlmPasswordAuthentication first,
                final NtlmPasswordAuthentication second) throws Exception {
            final int colon = server.lastIndexOf(':');
            final AtomicBoolean alter = new AtomicBoolean();
            try (TcpRelay relay = TcpRelay.to(server.substring(0, colon), Integer.parseInt(server.substring(colon + 1)))) {
                relay.inspectMessages((fromServer, message) -> {
                    // the command, then the status, which is 0 only in the reply that completes the logon
                    if (fromServer && message[4] == SMB_COM_SESSION_SETUP_ANDX && Arrays.equals(message, 5, 9, new byte[4], 0, 4)
                            && alter.compareAndSet(true, false)) {
                        message[5] = 0x16;
                        message[8] = (byte) 0xC0;
                    }
                });
                final UniAddress dc = UniAddress.getByName(relay.host());
                SmbSession.logon(dc, relay.port(), first);

                alter.set(true);
                final SmbException e = assertThrows(SmbException.class, () -> SmbSession.logon(dc, relay.port(), second));
                assertTrue(!alter.get(), "no reply was altered, the logon failed for another reason: " + e);
                assertTrue(e.getMessage().contains("Signature verification failed"), e.toString());

                SmbSession.logon(dc, relay.port(), second);
                new SmbFile("smb1://" + relay.host() + ":" + relay.port() + "/share/", second).list();
            }
        }
    }
}
