#!/bin/sh
#
# Creates the fixture layout that the jcifs integration tests expect and then
# runs smbd in the foreground. The layout mirrors build_helpers/win-setup.ps1 so
# that the same tests can run against either backend.
set -eu

PASSWORD="${SMB_TEST_PASSWORD:-Public-Fixture-Not-A-Secret-1!}"
DFS_TARGET_HOST="${SMB_DFS_TARGET_HOST:-localhost}"

for share in share share-encrypted dfs dfs2 public users testuser1private testuser2private symlinks small; do
    mkdir -p "/srv/${share}"
    chmod 0777 "/srv/${share}"
done

# Deliberately outside every share, so a symlink pointing here crosses the
# share boundary.
mkdir -p /srv/outside
chmod 0777 /srv/outside

# A share the test accounts may connect to and may not list.
mkdir -p /srv/listdenied
chmod 0711 /srv/listdenied

mkdir -p /var/log/samba /var/lib/samba/private

for user in testuser1 testuser2; do
    adduser -D -H -s /sbin/nologin "${user}"
    printf '%s\n%s\n' "${PASSWORD}" "${PASSWORD}" | smbpasswd -a -s "${user}"
    smbpasswd -e "${user}"
done

# Accounts whose names String.toUpperCase changes in a way the server does not.
# adduser refuses non-ASCII names, so they are written to the account files.
uid=2000
for user in ußıµ uς; do
    echo "${user}:x:${uid}:${uid}::/nonexistent:/sbin/nologin" >> /etc/passwd
    echo "${user}:x:${uid}:" >> /etc/group
    printf '%s\n%s\n' "${PASSWORD}" "${PASSWORD}" | smbpasswd -a -s "${user}"
    smbpasswd -e "${user}"
    uid=$((uid + 1))
done

# A local group holding both accounts, for the tests that expand a group named
# in a DACL into its members. The Unix group alone is not enough: Samba answers
# SAMR alias queries only for a group it has mapped, and it keeps alias
# membership in its own database rather than in /etc/group.
addgroup jcifsgroup
for user in testuser1 testuser2; do
    addgroup "${user}" jcifsgroup
done
net groupmap add unixgroup=jcifsgroup ntgroup=jcifsgroup type=local >/dev/null
for user in testuser1 testuser2; do
    net sam addmem jcifsgroup "${user}" >/dev/null
done

# ---------------------------------------------------------------- fixtures --
printf 'target file contents\n' > /srv/share/target.txt
mkdir -p /srv/share/subdir
printf 'inside subdir\n' > /srv/share/subdir/inside.txt
printf 'outside the share\n' > /srv/outside/outside.txt
chmod -R 0777 /srv/share /srv/outside

# Symlinks: inside the share, to a directory, broken, outside the share, relative.
ln -sfn target.txt                /srv/share/link-to-file
ln -sfn subdir                    /srv/share/link-to-dir
ln -sfn missing.txt               /srv/share/link-broken
ln -sfn /srv/outside/outside.txt  /srv/share/link-outside
ln -sfn ./target.txt              /srv/share/link-relative

# Files the connecting account is granted less than the share is. The share
# itself is writable by both accounts, so anything that reports access from the
# share alone reports the same answer for all three of these - only the access
# the server computes for the file itself tells them apart. Created after the
# blanket chmod above so it does not undo them, and owned by root, which is the
# account none of the tests authenticate as.
mkdir -p /srv/share/access
printf 'readable contents\n'  > /srv/share/access/readable.txt
printf 'read-only contents\n' > /srv/share/access/readonly.txt
printf 'secret contents\n'    > /srv/share/access/noaccess.txt
chmod 0777 /srv/share/access
chmod 0666 /srv/share/access/readable.txt
# Readable by everyone, writable only by root.
chmod 0444 /srv/share/access/readonly.txt
# Unreadable by anyone but root. The directory stays searchable, so the account
# can still stat the file: that is what keeps it reporting that it exists while
# its contents stay unreachable.
chmod 0600 /srv/share/access/noaccess.txt

# A file whose group is the local group above, so the group appears in the
# file's DACL by name. Owned by root for the same reason as the files above.
mkdir -p /srv/share/groups
printf 'group contents\n' > /srv/share/groups/group.txt
chmod 0777 /srv/share/groups
chown root:jcifsgroup /srv/share/groups/group.txt
chmod 0640 /srv/share/groups/group.txt

# The same shapes again in the share that reports links rather than resolving
# them. Every in-share target is relative, which is the only form a client can
# resolve: an absolute target names a path in the server's own namespace.
# link-outside keeps an absolute one on purpose - that is the case a resolver
# has to refuse rather than follow.
printf 'target file contents\n' > /srv/symlinks/target.txt
mkdir -p /srv/symlinks/subdir
printf 'inside subdir\n' > /srv/symlinks/subdir/inside.txt
chmod -R 0777 /srv/symlinks

ln -sfn target.txt                /srv/symlinks/link-to-file
ln -sfn subdir                    /srv/symlinks/link-to-dir
ln -sfn missing.txt               /srv/symlinks/link-broken
ln -sfn /srv/outside/outside.txt  /srv/symlinks/link-outside

# DFS links. "link" and "link-extra" share a prefix on purpose: unbounded
# prefix matching has been a recurring defect class in the DFS referral code.
ln -sfn "msdfs:${DFS_TARGET_HOST}\\share"                              /srv/dfs/link
ln -sfn "msdfs:${DFS_TARGET_HOST}\\users"                              /srv/dfs/link-extra
ln -sfn "msdfs:${DFS_TARGET_HOST}\\missing,${DFS_TARGET_HOST}\\share"  /srv/dfs/multi
ln -sfn "msdfs:${DFS_TARGET_HOST}\\missing"                            /srv/dfs/broken
# Like "multi" in the other order: jcifs tries the last target first, so here the dead one.
ln -sfn "msdfs:${DFS_TARGET_HOST}\\share,${DFS_TARGET_HOST}\\missing"  /srv/dfs/failover
# Links to another namespace root, which has a link of its own, and to the share
# whose symbolic links the client resolves.
ln -sfn "msdfs:${DFS_TARGET_HOST}\\dfs2"                               /srv/dfs/interlink
ln -sfn "msdfs:${DFS_TARGET_HOST}\\dfs"                                /srv/dfs/samename
# The same again under a name as long as "link", so that a path cut by the wrong one of the two still names a file.
ln -sfn "msdfs:${DFS_TARGET_HOST}\\dfs"                                /srv/dfs/same
ln -sfn "msdfs:${DFS_TARGET_HOST}\\dfs2"                               /srv/dfs/root
# The address DfsReconnectIT's relay listens on, which it also reaches the namespace by.
ln -sfn "msdfs:127.0.0.1\\share"                                        /srv/dfs2/back
ln -sfn "msdfs:${DFS_TARGET_HOST}\\share"                              /srv/dfs2/link
# Links whose targets cannot be used: one refuses the test account, one names a server that does not exist, with a share
# named like the root the link is on. Their names are as long as "interlink", the link that leads to that root.
ln -sfn "msdfs:nohost.invalid\\dfs2"                                     /srv/dfs2/elsewhere
ln -sfn "msdfs:${DFS_TARGET_HOST}\\testuser2private"                   /srv/dfs2/forbidden
# As "failover", to another namespace root, where the request after the switch has to name the target that answered.
ln -sfn "msdfs:${DFS_TARGET_HOST}\\dfs2,${DFS_TARGET_HOST}\\missing"   /srv/dfs/failoverroot
ln -sfn "msdfs:${DFS_TARGET_HOST}\\symlinks"                           /srv/dfs/symlinks

# A link that leads to a folder of a share rather than to its root, and one that sits in a plain directory of the
# namespace: what delete() must not reach through.
ln -sfn "msdfs:${DFS_TARGET_HOST}\\share\\guarded"                      /srv/dfs/sublink
mkdir -p /srv/dfs/nested
ln -sfn "msdfs:${DFS_TARGET_HOST}\\share\\guarded"                      /srv/dfs/nested/inner
chmod 0777 /srv/dfs/nested

testparm --suppress-prompt >/dev/null

exec smbd --foreground --no-process-group --debug-stdout
