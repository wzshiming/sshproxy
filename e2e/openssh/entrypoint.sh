#!/bin/sh
# Runs sshd with tunnel forwarding allowed, for root with the key in AUTHORIZED_KEY.
set -e
ssh-keygen -A >/dev/null
mkdir -p /root/.ssh
chmod 700 /root/.ssh
echo "$AUTHORIZED_KEY" > /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
# An account without a password is locked for sshd; root gets no usable one.
sed -i 's/^root:!/root:*/' /etc/shadow
exec /usr/sbin/sshd -D -e \
	-o PermitRootLogin=prohibit-password \
	-o PermitTunnel=yes \
	-o PasswordAuthentication=no
