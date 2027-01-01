# Samba as an Active Directory domain controller, for KerberosIT.
#
# The same Alpine release as the file server image in ../samba.
FROM alpine:3.23

RUN apk add --no-cache samba-dc

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 88 445

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
