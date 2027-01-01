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
sed -i '/^\[global\]/a \
    ntlm auth = disabled\
    server min protocol = NT1\
    server signing = mandatory' /etc/samba/smb.conf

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

testparm --suppress-prompt >/dev/null

exec samba --interactive --debug-stdout
