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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Security descriptors, SID lookups and listings of the legacy classes on a server whose port is not the default one.
 *
 * <p>
 * Each case has a JVM of its own, so that the SID cache of an earlier one does not answer for the server.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
class LegacyAclIT extends LegacySambaIT {

    @ParameterizedTest(name = "{0}, {1}")
    @CsvSource({ "resolvedDacl, defaults", "resolvedDacl, signed", "resolvedDacl, no-extended-security", "lazyDacl, defaults",
            "lazyDacl, signed" })
    @DisplayName("a DACL names its accounts, whether they are resolved at once or on first use")
    void daclNamesItsAccounts(final String scenario, final String profile) throws Exception {
        runClient(Client.class, profile, List.of(), scenario);
    }

    @ParameterizedTest(name = "{0}, {1}")
    @CsvSource({ "resolvedShareSecurity, defaults", "resolvedShareSecurity, signed", "resolvedShareSecurity, no-extended-security",
            "lazyShareSecurity, defaults" })
    @DisplayName("the security of a share names its accounts")
    void shareSecurityNamesItsAccounts(final String scenario, final String profile) throws Exception {
        runClient(Client.class, profile, List.of(), scenario);
    }

    @ParameterizedTest(name = "{0}, {1}")
    @CsvSource({ "resolvedMembers, defaults", "resolvedMembers, signed", "lazyMembers, defaults", "localGroups, defaults" })
    @DisplayName("the members of a group in a DACL are looked up on the server of the file")
    void membersOfAGroupAreLookedUp(final String scenario, final String profile) throws Exception {
        runClient(Client.class, profile, List.of(), scenario);
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "defaults", "signed", "no-extended-security" })
    @DisplayName("the owner of a file is looked up on the server of the file")
    void ownerIsLookedUp(final String profile) throws Exception {
        runClient(Client.class, profile, List.of(), "owner");
    }

    /** The legacy client. */
    public static final class Client {

        /**
         * @param args server, share, user, password and scenario
         */
        public static void main(final String[] args) {
            try {
                run(args[0], args[1], new NtlmPasswordAuthentication("", args[2], args[3]), args[4]);
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }

        private static void run(final String server, final String share, final NtlmPasswordAuthentication auth, final String scenario)
                throws Exception {
            final String shareUrl = "smb1://" + server + "/" + share + "/";
            // made by the fixture: owned by root, its group is jcifsgroup, mode 0640
            final SmbFile groupFile = new SmbFile(shareUrl + "groups/group.txt", auth);

            switch (scenario) {
            case "resolvedDacl" -> assertGroupFileAcl(groupFile.getSecurity(true));
            case "lazyDacl" -> assertGroupFileAcl(groupFile.getSecurity());
            case "resolvedShareSecurity" -> assertShareAcl(new SmbFile(shareUrl, auth).getShareSecurity(true));
            case "lazyShareSecurity" -> assertShareAcl(new SmbFile(shareUrl + "groups/group.txt", auth).getShareSecurity(false));
            case "resolvedMembers" -> {
                final SID group = sidNamed(groupFile.getSecurity(true), "jcifsgroup");
                assertMembers(group.getGroupMemberSids(server, auth, SID.SID_FLAG_RESOLVE_SIDS));
            }
            case "lazyMembers" -> {
                final SID group = sidNamed(groupFile.getSecurity(true), "jcifsgroup");
                assertMembers(group.getGroupMemberSids(server, auth, 0));
            }
            case "localGroups" -> {
                final SID serverSid = SID.getServerSid(server, auth);
                assertEquals(SID.SID_TYPE_DOMAIN, serverSid.getType());
                final Map<?, ?> groups = SID.getLocalGroupsMap(server, auth, SID.SID_FLAG_RESOLVE_SIDS);
                final Map<String, String> memberships = new TreeMap<>();
                groups.forEach((member, of) -> memberships.put(((SID) member).getAccountName(),
                        ((List<?>) of).stream().map(g -> ((SID) g).getAccountName()).toList().toString()));
                assertEquals(Map.of("testuser1", "[jcifsgroup]", "testuser2", "[jcifsgroup]"), memberships);
            }
            case "owner" -> {
                final SmbFile file = new SmbFile(shareUrl + "owned-" + UUID.randomUUID(), auth);
                try (OutputStream out = new SmbFileOutputStream(file)) {
                    out.write(1);
                }
                final SID owner = file.getOwnerUser();
                assertEquals("testuser1", owner.getAccountName());
                assertEquals(SID.SID_TYPE_USER, owner.getType(), owner.toDisplayString());
                final SID owningGroup = file.getOwnerGroup();
                assertEquals("testuser1", owningGroup.getAccountName(), owningGroup.toString());
                file.delete();
            }
            default -> throw new IllegalArgumentException(scenario);
            }
        }

        private static void assertGroupFileAcl(final ACE[] aces) {
            assertNotNull(aces);
            final Map<String, Integer> types = new TreeMap<>();
            for (final ACE ace : aces) {
                types.put(ace.getSID().getAccountName(), ace.getSID().getType());
            }
            assertEquals(Map.of("root", SID.SID_TYPE_USER, "jcifsgroup", SID.SID_TYPE_ALIAS, "Everyone", SID.SID_TYPE_WKN_GRP), types,
                    Arrays.toString(aces));
            for (final ACE ace : aces) {
                if ("jcifsgroup".equals(ace.getSID().getAccountName())) {
                    assertTrue(ace.isAllow() && (ace.getAccessMask() & ACE.FILE_READ_DATA) != 0, "the group reads the file: " + ace);
                }
            }
        }

        private static void assertShareAcl(final ACE[] aces) {
            assertNotNull(aces);
            assertEquals(1, aces.length, Arrays.toString(aces));
            assertEquals("S-1-1-0", aces[0].getSID().toString());
            assertEquals("Everyone", aces[0].getSID().getAccountName());
            assertEquals(SID.SID_TYPE_WKN_GRP, aces[0].getSID().getType());
            assertTrue(aces[0].isAllow(), aces[0].toString());
        }

        private static SID sidNamed(final ACE[] aces, final String name) {
            return Arrays.stream(aces)
                    .map(ACE::getSID)
                    .filter(sid -> name.equals(sid.getAccountName()))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("no entry for " + name + ": " + Arrays.toString(aces)));
        }

        private static void assertMembers(final SID[] members) {
            final Map<String, Integer> types = new TreeMap<>();
            for (final SID member : members) {
                types.put(member.getAccountName(), member.getType());
            }
            assertEquals(Map.of("testuser1", SID.SID_TYPE_USER, "testuser2", SID.SID_TYPE_USER), types, Arrays.toString(members));
        }
    }
}
