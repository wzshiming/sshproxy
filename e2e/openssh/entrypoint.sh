#!/bin/sh
# Runs sshd for root, who logs in with the key in AUTHORIZED_KEY or with the
# password in PASSWORD.
set -e
ssh-keygen -A >/dev/null
mkdir -p /root/.ssh
chmod 700 /root/.ssh
echo "$AUTHORIZED_KEY" > /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
if [ -n "$PASSWORD" ]; then
	echo "root:$PASSWORD" | chpasswd >/dev/null 2>&1
else
	# An account without a password is locked for sshd; root gets no usable one.
	sed -i 's/^root:!/root:*/' /etc/shadow
fi
# The configuration of the image allows no forwarding. The tests log in many
# times from one address, and some of them fail to on purpose: sshd is not to
# hold that against the address.
exec /usr/sbin/sshd -D -e \
	-o PermitRootLogin=yes \
	-o PasswordAuthentication=yes \
	-o PerSourcePenalties=no \
	-o MaxStartups=100 \
	-o AllowTcpForwarding=yes \
	-o AllowStreamLocalForwarding=yes \
	-o StreamLocalBindUnlink=yes \
	-o PermitTunnel=yes
