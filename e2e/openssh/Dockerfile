# OpenSSH server and client for the interoperability tests of ../openssh_test.go.
FROM alpine:3.22
RUN apk add --no-cache openssh netcat-openbsd socat sshpass iproute2
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
