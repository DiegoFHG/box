#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Removes firewall rules under running sandboxes. Needs root and box on the PATH.
# Clears the filter table for a moment, so it refuses to run on a server that has rules of its own.
PY=python:3.13-alpine; IMG=alpine:3.22; W=$(mktemp -d); N=f$$; pass=0; fail=0
[ -z "$(iptables -S | grep -v ^-P)$(box ps | tail -n +2)" ] || { echo "this server has firewall rules or running sandboxes; not touching them"; exit 2; }
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
want(){ case "$2" in *"$3"*) ok "$1";; *) no "$1" "wanted '$3', got: $(echo "$2"|tail -3|cut -c1-300)";; esac; }
HOSTIP=$(hostname -I | awk '{print $1}'); echo x >$W/f; python3 -I -m http.server 8096 -d $W >/dev/null 2>&1 & H=$!; trap 'kill $H 2>/dev/null; rm -rf $W' EXIT
num(){ box trace -l | grep -m1 " $1\$" | cut -d' ' -f1; }
gone(){ for i in $(seq 60); do box ps | grep -q " $1 " || return 0; sleep .1; done; return 1; }
box run --container $PY true; box run --container $IMG true

echo "-- rules removed while running"
box run --container -d --name $N-busy --net internet $PY python3 -uc "import socket,time
t=time.time()
while True:
    s=socket.socket(); s.settimeout(.05)
    try: s.connect(('$HOSTIP',8096)); print('reached',round(time.time()-t,2))
    except OSError: pass
    s.close()" >/dev/null; box run --container -d --name $N-port -p 127.0.0.1::80 $IMG sleep 90 >/dev/null; box run --container -d --name $N-join --join $N $IMG sleep 90 >/dev/null; box run --container -d --name $N-off $IMG sleep 90 >/dev/null
sleep 2; b=$(num $N-busy); [ $(box ps | grep -c $N-) = 4 ] && [ -z "$(box logs $b)" ] && ok "four running, server not reachable" || no "start" "$(box ps)"
iptables -F; for x in busy port join; do gone $N-$x && ok "firewall cleared: $x stopped" || no "$x" "still running"; done
want "the history says why" "$(box trace $b)" "KILL     firewall:"; want "and so does the end" "$(box trace $b | tail -1)" "killed by rule firewall"
l=$(box logs $b | grep reached); echo "info  the server was reachable for $(echo "$l" | awk 'NR==1{a=$2}END{print (NR? $2-a : 0)}') s in between ($(echo -n "$l" | grep -c .) connections)"
box ps | grep -q $N-off && ok "a sandbox without a network is left alone" || no "off" "stopped"; box stop $N-off >/dev/null
box clean; [ -z "$(iptables -S | grep -v ^-P)" ] && ok "leftover chains are removed" || no "leftovers" "$(iptables -S | grep -v ^-P | head -3)"
one(){ box run --container -d --name $N-$1 --net internet $IMG sleep 90 >/dev/null; I=$(num $N-$1); }
one hook; iptables -D FORWARD -i bx$I -j BOX-$I; gone $N-hook && ok "one hook removed: stopped" || no "hook" "still running"
one inner; iptables -D BOX-$I -d 10.0.0.0/8 -j BOX-D-$I; gone $N-inner && ok "one block removed: stopped" || no "inner" "still running"
one add; iptables -I BOX-$I 1 -j ACCEPT; gone $N-add && ok "a rule added to its chains: stopped" || no "added" "still running"
box run --container --net internet $IMG sleep 9 2>$W/e & p=$!; sleep 1.5; iptables -F; wait $p; c=$?; [ $c = 123 ] && ok "in the foreground: exit code 123" || no "exit code" "$c"; want "with a message" "$(cat $W/e)" "killed by rule firewall"

echo "-- no false alarms"
for i in $(seq 10); do box run --container -d --name $N-n$i --time 25s --join $N --net internet $IMG sleep 60 >/dev/null & done; wait $(jobs -p | grep -v "^$H$")
box run --container -d --name $N-list --time 25s --allow-net one.one.one.one:80 ${DNS:+--dns $DNS} $IMG sh -c 'while :; do nc -w1 one.one.one.one 80 </dev/null; sleep .3; done' >/dev/null
u=$(cat /proc/loadavg); a=$(date +%s); while [ $(( $(date +%s)-a )) -lt 14 ]; do for i in 1 2 3; do box run --container --join $N $IMG true || echo bad >>$W/bad & done; iptables -I FORWARD 1 -s 192.0.2.1 -j DROP; iptables -A FORWARD -s 192.0.2.2 -j DROP; sleep .2; iptables -D FORWARD -s 192.0.2.1 -j DROP; iptables -D FORWARD -s 192.0.2.2 -j DROP; wait $(jobs -p | grep -v "^$H$"); done
n=$(box ps | grep -c $N-); [ $n = 11 ] && [ ! -e $W/bad ] && ok "11 sandboxes unharmed by other rules, new members and changing lists" || no "false alarm" "$n of 11 running $(cat $W/bad 2>/dev/null | wc -l) bad"
box stop $(box ps | awk "\$2 ~ /^$N/{print \$2}") >/dev/null; box clean; [ -z "$(iptables -S | grep -v ^-P)" ] && ok "nothing left behind" || no "left behind" "$(iptables -S | grep -v ^-P | head -3)"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
