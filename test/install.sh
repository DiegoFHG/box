#!/bin/bash
# Installs a release made by release.sh and tries it: ./test/install.sh FOLDER. Needs root, curl and python3, on a server that may be changed.
set -u; D=$(realpath "$1"); pass=0; fail=0; W=$(mktemp -d)
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
want(){ case "$2" in *"$3"*) ok "$1";; *) no "$1" "wanted '$3', got '$(echo "$2" | tail -8 | cut -c1-400)'";; esac; }
python3 -I -m http.server 8096 --bind 127.0.0.1 -d "$D" >/dev/null 2>&1 & H=$!; trap 'kill $H; box stop install-test >/dev/null 2>&1; rm -rf $W' EXIT
export BOX_DOWNLOAD=http://127.0.0.1:8096 no_proxy=127.0.0.1 NO_PROXY=127.0.0.1; V=$(sed -n 's/^VERSION=//p' "$D/install.sh"); sleep 1

sed 's/^SHA256=./SHA256=x/' "$D/install.sh" >$W/wrong; before=$(md5sum /usr/local/bin/box 2>&1)
want "a changed download is refused" "$(sh $W/wrong 2>&1)" "checksum"; [ "$(md5sum /usr/local/bin/box 2>&1)" = "$before" ] && ok "and nothing is installed" || no "and nothing is installed" "box changed"
head -c 1500 "$D/install.sh" >$W/half; sh $W/half >/dev/null 2>&1; [ "$(md5sum /usr/local/bin/box 2>&1)" = "$before" ] && ok "half a script does nothing" || no "half a script" "box changed"

r=$(cat "$D/install.sh" | sh 2>&1); c=$?; echo "$r" | sed 's/^/      /'; want "the install command works" "$c $r" "0 "; want "and says so" "$r" "is ready"
want "box check is happy" "$(box check; echo $?)" "ok       iptables
0"; want "the version is right" "$(box version)" "$V"
want "a function runs" "$(box run --time 60s alpine:3.22 echo hello 2>&1)" hello
want "a container runs" "$(box run --container alpine:3.22 sh -c 'echo x >/f; cat /f; id -un' 2>&1)" nobody
want "the network is off" "$(box run alpine:3.22 wget -T 2 -qO- http://1.1.1.1 2>&1)" "unreachable"
box run --container -d --name install-test alpine:3.22 sleep 600 >/dev/null
r=$(sh "$D/install.sh" 2>&1); want "a second time changes nothing" "$r" "already there"; want "gVisor is not downloaded again" "$(echo "$r" | grep -c "^downloading")" 1

# an update, from an older copy to the current one, while a container runs
g=$(readlink /opt/box/gvisor); cp -r /opt/box/$g /opt/box/gvisor-20250101.0; printf '#!/bin/sh\necho release-20250101.0\n' >/opt/box/gvisor-20250101.0/runsc; ln -sfn gvisor-20250101.0 /opt/box/gvisor
want "an old gVisor is refused" "$(box run alpine:3.22 true 2>&1)" "known escape"
want "setup replaces it" "$(box setup 2>&1; readlink /opt/box/gvisor; ls /opt/box | grep -c 20250101)" "$g
0"
want "what was running still does" "$(box ps)" install-test; box stop install-test >/dev/null 2>&1; want "and stops" "$(box ps)" ""
if [ -e /etc/box/containerd.toml ]; then
	box run --container -d --name install-test alpine:3.22 sleep 600 >/dev/null; systemctl restart box-containerd; want "a container survives a restart of box's containerd" "$(box ps)" install-test
	want "and a new one starts" "$(box run alpine:3.22 echo hello 2>&1)" hello
fi
echo; echo "$pass passed, $fail failed"; [ $fail = 0 ]
