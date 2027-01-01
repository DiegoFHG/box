#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Tries to get out of a box sandbox. Needs root, box on the PATH, and fakedns (see README).
cd "$(dirname "$0")"; FAKE=${FAKEDNS:-/tmp/fakedns}; IMG=alpine:3.22; pass=0; fail=0
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
want(){ case "$2" in *"$3"*) ok "$1";; *) no "$1" "wanted '$3', got: $(echo "$2"|tail -2|cut -c1-200)";; esac; }
box run --container $IMG true || exit 1
"$FAKE" >/tmp/fakedns.log 2>&1 & F=$!
W=$(mktemp -d); echo host-secret > "$W/index.html"; MARK=/root/box-marker-$$; echo host-secret > "$MARK"
python3 -I -m http.server 8099 -d "$W" >/dev/null 2>&1 & H=$!
trap 'kill $F $H 2>/dev/null; rm -rf "$W" "$MARK"' EXIT; sleep .7
HOSTIP=$(hostname -I | awk '{print $1}')
# t LABEL URL prints LABEL=open when a connection is made, LABEL=closed otherwise
# Any answer counts as open, also one that leads on to an https address.
T='t(){ o=$(wget -SqO- -T2 "http://$2/" 2>&1) && echo "$1=open" || case "$o" in *"server returned"*|*"HTTP/1."*) echo "$1=open";; *) echo "$1=closed";; esac; }; '

echo "-- network off"
r=$(box run --container $IMG sh -c "$T"'t pub 1.1.1.1 & t meta 169.254.169.254 & t host '"$HOSTIP"':8099 & wait; ls /sys/class/net | tr "\n" ,')
want "no public address" "$r" pub=closed; want "no metadata" "$r" meta=closed; want "no host" "$r" host=closed

echo "-- internet mode"
r=$(box run --container --net internet --dns 127.0.0.1:5399 $IMG sh -c "$T"'GW=$(awk "/nameserver/{print \$2}" /etc/resolv.conf)
t pub 1.1.1.1 & t name good.test-site.com & t meta 169.254.169.254 & t host '"$HOSTIP"':8099 & t gw $GW:8099 & t priv 10.0.0.1 & t rebind rebind.evil.com & t alias alias.evil.com & t metaname meta.evil.com & t inner db.corp.internal & t dns2 8.8.8.8:53 & t map "[::ffff:169.254.169.254]" & wait')
want "public address works" "$r" pub=open; want "public name works" "$r" name=open
for k in meta host gw priv rebind alias metaname inner dns2 map; do want "blocked: $k" "$r" "$k=closed"; done
grep -q corp.internal /tmp/fakedns.log && no "private name kept inside" "sent to the public resolver" || ok "private name kept inside"

echo "-- list mode"
r=$(box run --container --allow-net good.test-site.com:80 --dns 127.0.0.1:5399 $IMG sh -c "$T"'t ip0 1.1.1.1; t good good.test-site.com; t port good.test-site.com:443; t other other.test-site.com; t ip 9.9.9.9; t host '"$HOSTIP"':8099')
want "listed name works" "$r" good=open; for k in ip0 port other ip host; do want "blocked: $k" "$r" "$k=closed"; done

echo "-- one sandbox to another"
box run --container --net internet --time 10s $IMG sh -c 'ip -4 -o addr show eth0; (while :; do echo hi | nc -l -p 8000; done)' > "$W/a" 2>/dev/null & L=$!; sleep 1.5
A=$(grep -oE '10\.231\.[0-9]+\.[0-9]+' "$W/a" | head -1); C="nc -w 2 $A 8000 </dev/null && echo got || echo none"
# control: with the rules bypassed for a moment the same connection must work, or the test proves nothing
box run --container --net internet $IMG sh -c "sleep 1.5; $C" > "$W/c" 2>&1 & c=$!; sleep .8
iptables -I FORWARD 1 -s 10.231.0.0/16 -d 10.231.0.0/16 -j ACCEPT; wait $c; iptables -D FORWARD -s 10.231.0.0/16 -d 10.231.0.0/16 -j ACCEPT
want "control: reachable without the rules" "$(cat "$W/c")" got
r=$(box run --container --net internet $IMG sh -c "$C"); want "sandbox $A not reachable" "$r" none

echo "-- host files and privileges (standard)"
r=$(box run --container $IMG sh -c 'uname -r; id -u; cat '"$MARK"' 2>&1; find / -name "box-marker-*" 2>/dev/null | wc -l | sed "s/^/found=/"
cat /proc/1/root'"$MARK"' 2>&1; mknod /dev/hd b 254 0 2>&1; head -c 16 /dev/hd >/dev/null 2>&1 && echo disk=read || echo disk=no
echo x > /proc/sys/kernel/core_pattern 2>/dev/null && echo core=written || echo core=no
echo b > /proc/sysrq-trigger 2>/dev/null && echo sysrq=written || echo sysrq=no
mount -t tmpfs t /mnt 2>/dev/null && echo mount=yes || echo mount=no
date -s 2001-01-01 >/dev/null 2>&1; ps | wc -l | sed "s/^/procs=/"; ls /dev | tr "\n" ,; cat /proc/cmdline')
want "separate kernel" "$r" gvisor; want "no host files" "$r" found=0; want "no host disk" "$r" disk=no; want "no core_pattern" "$r" core=no; want "no sysrq" "$r" sysrq=no
case "$r" in *host-secret*) no "marker unread" "$r";; *) ok "marker unread";; esac
[ "$(date +%Y)" -ge 2026 ] && ok "host clock unchanged" || no "host clock" "$(date)"
box run --container $IMG sh -c 'rm -rf /bin/busybox /etc /lib; true' >/dev/null 2>&1; want "image unchanged by an earlier run" "$(box run --container $IMG cat /etc/alpine-release 2>&1)" 3.22
box run --container $IMG sleep 4 & sleep 1; u=$(for p in $(pgrep -f 'gvisor_sentry|runsc-sandbox'); do awk '/^Uid/{u=$3}/^CapEff/{print u" "$2}' /proc/$p/status; done | sort | uniq -c | tr '\n' ';'); echo "info  sandbox host processes (count uid caps): $u"; wait %% 2>/dev/null

echo "-- never root"
r=$(box run --container $IMG sh -c 'id -u; id -G; grep Cap /proc/self/status; echo x >/etc/passwd; su -c "id -u"' 2>&1); want "an image made for root runs as nobody" "$(echo "$r" | head -2 | tr '\n' ' ')" "65534 65534 "; [ "$(echo "$r" | grep -c '0000000000000000')" = 5 ] && ok "without any privilege" || no "privileges" "$r"
want "another user" "$(box run --container --user 1000:1001 $IMG id 2>&1)" "uid=1000 gid=1001"; want "a user by name" "$(box run --container --user mail $IMG id -un 2>&1)" mail
for u in root 0 0:0 00 +0 root:mail 0:1000; do want "refused --user $u" "$(box run --container --user=$u $IMG id 2>&1)" "nothing runs as root"; done
want "functions keep nobody" "$(box run --user 1000 $IMG id 2>&1)" "always run as nobody"
echo '#include <stdio.h>
#include <unistd.h>
int main(){setuid(0);printf("%d %d\n",getuid(),geteuid());}' | gcc -static -w -x c - -o $W/suid && chmod 4755 $W/suid; chmod 755 $W; want "root's set-user-id programs give nothing" "$(box run --container -v $W:/w $IMG sh -c 'ls -ln /w/suid; /w/suid' 2>&1 | awk '{print $1,$2,$3}' | xargs)" "-rwsr-xr-x 1 0 65534 65534"

echo "-- running out of things"
r=$(box run --container --memory 64m $IMG sh -c 'a=x; while :; do a=$a$a; done' 2>&1); echo "info  memory bomb: exit $? $(echo "$r"|tail -1|cut -c1-120)"; free -m | awk '/Mem/{print "info  host memory free MB: "$7}'
r=$(box run --container --disk 64m $IMG sh -c 'dd if=/dev/zero of=/big bs=1M count=300 2>&1 | tail -1; du -m /big | cut -f1 | sed "s/^/size=/"' 2>&1); echo "info  disk filler: $(echo $r|cut -c1-160)"
s=$(date +%s%N); box run --container --strict --time 5s $IMG sh -c 'f(){ f|f& }; f; sleep 60' >/dev/null 2>&1; echo "info  fork bomb: exit $? after $(( ($(date +%s%N)-s)/1000000 )) ms"

echo "-- refused options"
for a in "--privileged" "--net host" "--allow-net 169.254.169.254:80" "--allow-net 127.0.0.1:80" "-v /:/h" "--allow-net x.com" "-e PATH"; do box run --container $a $IMG true >/dev/null 2>&1; [ $? = 2 ] && ok "refused $a" || no "refused $a" "accepted"; done
echo "-- left behind"; wait $L; l="$(ls /run/box/runs /var/lib/box/launchers /run/netns | grep -v : | grep -c .)$(iptables -S | grep -c BOX)"; [ "$l" = 00 ] && ok "nothing left behind" || no "nothing left behind" "$l"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
