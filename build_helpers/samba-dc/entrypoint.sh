#!/bin/sh
#
# Provisions a throwaway Active Directory domain and runs Samba as its domain
# controller: a KDC on port 88 and a file server on port 445.
set -eu

PASSWORD="${SMB_TEST_PASSWORD:-Public-Fixture-Not-A-Secret-1!}"
# The name the client addresses the server by, which its service ticket has to be for.
SPN_HOST="${SMB_SPN_HOST:-localhost}"

# The xattr database stands in for the file system attributes a container does not have.
rm -f /etc/samba/smb.conf
samba-tool domain provision --realm=JCIFS.TEST --domain=JCIFS --server-role=dc --host-name=dc1 \
    --dns-backend=SAMBA_INTERNAL --adminpass="${PASSWORD}" \
    --option="vfs objects = dfs_samba4 acl_xattr xattr_tdb" \
    --option="xattr_tdb:file = /var/lib/samba/xattr.tdb" >/tmp/provision.log 2>&1 \
    || { cat /tmp/provision.log; exit 1; }

samba-tool user create testuser1 "${PASSWORD}"
samba-tool spn add "cifs/${SPN_HOST}" 'DC1$'

# NTLM is switched off, so that a logon that succeeds can only have used a ticket. SMB1 is let in to test it too.
# Multichannel is off as in ../samba: a second connection of one client is handed to the process that serves the first,
# and a request that arrives meanwhile is lost.
sed -i '/^\[global\]/a \
    server multi channel support = no\
    ntlm auth = disabled\
    server min protocol = NT1\
    server signing = mandatory' /etc/samba/smb.conf

# The legacy client has no Kerberos, so DomainDfsIT lets NTLM in.
[ -z "${SMB_NTLM_AUTH:-}" ] || sed -i "s/ntlm auth = disabled/ntlm auth = ${SMB_NTLM_AUTH}/" /etc/samba/smb.conf

mkdir -p /srv/share /srv/share-encrypted
chmod 0777 /srv/share /srv/share-encrypted
cat >>/etc/samba/smb.conf <<'EOF'

[share]
    path = /srv/share
    read only = no

[share-encrypted]
    path = /srv/share-encrypted
    read only = no
    smb encrypt = required
EOF

# Domain-based DFS, for DomainDfsIT: one namespace root hosted here, and one hosted on a member server, of which the
# domain controller only tells where it is.
if [ -n "${SMB_DFS_MEMBER:-}" ]; then
    mkdir -p /srv/dfs/nested /srv/share/guarded
    chmod 0777 /srv/dfs /srv/dfs/nested /srv/share/guarded
    ln -sfn "msdfs:dc1.jcifs.test\\share" /srv/dfs/link
    # a link in a plain directory of the namespace, to a folder of a share: what delete() must not reach through
    echo 'behind a link' >/srv/share/guarded/kept.txt
    ln -sfn "msdfs:dc1.jcifs.test\\share\\guarded" /srv/dfs/nested/inner
    ln -sfn "msdfs:${SMB_DFS_MEMBER}\\share" /srv/dfs/remote
    echo 'in the share on the domain controller' >/srv/share/on-dc.txt
    echo 'logon script' >/var/lib/samba/sysvol/jcifs.test/scripts/logon.cmd
    chmod 0644 /var/lib/samba/sysvol/jcifs.test/scripts/logon.cmd
    cat >>/etc/samba/smb.conf <<EOF

[dfs]
    path = /srv/dfs
    read only = no
    msdfs root = yes

[corp]
    path = /srv/dfs
    msdfs root = yes
    msdfs proxy = \\\\${SMB_DFS_MEMBER}\\corp
EOF
fi

testparm --suppress-prompt >/dev/null

exec samba --interactive --debug-stdout
