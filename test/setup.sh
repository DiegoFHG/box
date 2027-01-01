#!/bin/sh
# Prepares a fresh Ubuntu or Debian machine for the tests: packages, containerd, gVisor, box and fakedns. Needs root and Go. Not meant for a server in use.
set -e
cd "$(dirname "$0")/.."
containerd=2.4.3 containerd_sum=6dd3ba14eaf09019fc38e75a37943f1465d042044587919e3423214775c46f3c
gvisor=20261230.0 gvisor_sum=6cf891ee9207a05b1ee5807924c2d61b78f55f5379fb21f73480da0a39d07bb0b32ae2236e2e918fdaf8d97411452934fe79bd4a0875c57fe8b75494d2f6e1d0
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT

apt-get -qq update
apt-get -qq install -y gcc libc6-dev erofs-utils iproute2 iptables dpkg-dev openssl python3 curl bzip2 >/dev/null

curl -sSfL --retry 3 -o "$W/containerd" "https://github.com/containerd/containerd/releases/download/v$containerd/containerd-$containerd-linux-amd64.tar.gz"
echo "$containerd_sum  $W/containerd" | sha256sum -c --quiet
tar -xzf "$W/containerd" -C /usr/local

curl -sSfL --retry 3 -o "$W/gvisor" "https://storage.googleapis.com/gvisor/releases/release/$gvisor/x86_64/gvisor.tar.bz2"
echo "$gvisor_sum  $W/gvisor" | sha512sum -c --quiet
mkdir -p /opt/box/gvisor
tar -xjf "$W/gvisor" -C /opt/box/gvisor --no-same-owner

./build.sh
go build -o /tmp/fakedns ./test/tools/fakedns
if ! ctr version >/dev/null 2>&1; then
	setsid /usr/local/bin/containerd >/var/log/containerd-test.log 2>&1 </dev/null &
	for i in $(seq 100); do ctr version >/dev/null 2>&1 && break; sleep .1; done
fi
box check
