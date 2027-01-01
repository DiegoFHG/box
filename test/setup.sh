#!/bin/sh
# Prepares a fresh Ubuntu or Debian machine for the tests: box as built from here, what box setup installs, and what the tests need.
# Needs root, systemd and Go. Not meant for a server in use.
set -e
cd "$(dirname "$0")/.."
apt-get -qq update
apt-get -qq install -y gcc libc6-dev erofs-utils iproute2 iptables dpkg-dev openssl python3 >/dev/null
./build.sh
go build -o /tmp/fakedns ./test/tools/fakedns
box setup
box check
