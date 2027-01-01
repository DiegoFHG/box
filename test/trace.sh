#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Checks what box records, and that the record survives. Needs root and box on the PATH.
IMG=alpine:3.22; H=/var/lib/box/history; pass=0; fail=0; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
want(){ case "$2" in *"$3"*) ok "$1";; *) no "$1" "wanted '$3', got: $(echo "$2"|tail -3|cut -c1-300)";; esac; }
never(){ case "$2" in *"$3"*) no "$1" "found '$3'";; *) ok "$1";; esac; }
newest(){ box trace -l | head -1 | cut -d' ' -f1; }
watcher(){ pgrep -n -f '^box-helper watch'; }
sentry(){ pgrep -f "runsc-sandbox.*$1|gvisor_sentry.*$1"; }
box run --container $IMG true || exit 1

echo "-- what is recorded"
box run --container -e SECRET=hunter2 $IMG sh -c 'nc -w1 1.2.3.4 80; nc -w1 ::ffff:1.2.3.5 81; ls /nothere; printf "#!/bin/sh\necho s" > /tmp/s; chmod +x /tmp/s; /tmp/s' >/dev/null 2>&1; r=$(box trace); j=$(cat $H/$(newest).jsonl)
want "program launch" "$r" "ls /nothere"; want "script launch" "$r" "/tmp/s"; want "offline connection" "$r" "1.2.3.4:80: blocked, network is off  by nc"
want "IPv4 inside IPv6" "$r" "1.2.3.5:81"; want "exit code" "$r" "finished, exit code 0"; never "variables stay out of the history" "$j" hunter2
box run --container --net internet $IMG sh -c 'nc -w1 1.1.1.1 80 </dev/null; nc -w1 169.254.169.254 80; echo x | nc -u -w1 9.9.9.9 999; echo x | nc -u -w1 10.0.0.9 999; ping -c1 -W1 10.0.0.8; nslookup db.internal' >/dev/null 2>&1; r=$(box trace)
want "allowed connection" "$r" "tcp 1.1.1.1:80: allowed  by nc"; want "blocked metadata" "$r" "tcp 169.254.169.254:80: blocked  by nc"
want "UDP allowed" "$r" "udp 9.9.9.9:999: allowed"; want "UDP blocked" "$r" "udp 10.0.0.9:999: blocked"; want "private name" "$r" "db.internal: refused: private name"
box run --container --trace-files $IMG cat /etc/shadow >/dev/null; want "files on request" "$(box trace)" "open     /etc/shadow  by cat"
box run --container $IMG cat /etc/shadow >/dev/null; never "files off by default" "$(box trace)" "open "
box run --container $IMG sh -c 'true "$(printf "\033[2J")"; /bin/echo "$(printf "\033]0;owned\007\033[2J")"' >/dev/null; r=$(box trace); never "control codes cannot reach the terminal" "$r" $'\033'; want "and are shown as text" "$r" '\x1b'
want "socket and history are not in the sandbox" "$(box run --container $IMG sh -c 'ls /run/box /var/lib/box 2>&1; find / -name "*.jsonl" -o -name events.sock 2>/dev/null | wc -l')" "0"

echo "-- the history survives"
box run --container --time 1s $IMG sh -c 'nc -w1 1.2.3.4 80; sleep 50' >/dev/null 2>&1; r=$(box trace); want "time limit: history" "$r" 1.2.3.4; want "time limit: reason" "$r" "out of time"
box run --container --memory 64m $IMG sh -c '/bin/echo first; a=x; while :; do a=$a$a; done' >/dev/null 2>&1; r=$(box trace); want "out of memory: history" "$r" "echo first"; want "out of memory: reason" "$r" "memory limit"
box run --container $IMG sh -c '/bin/echo before; sleep 50' >/dev/null 2>&1 & sleep 1.2; I=$(newest)
(timeout 3 box trace $I > "$W/live") & sleep .5; want "live view, before the end" "$(cat "$W/live")" "echo before"
kill -9 $(sentry $I); wait %1 2>/dev/null; wait; r=$(box trace $I); want "sandbox killed from outside: history" "$r" "echo before"; want "live view ends with the run" "$(cat "$W/live")" " end "
box run --container $IMG sleep 50 >/dev/null 2>&1 & P=$!; sleep 1; I=$(newest); kill -9 $P; wait $P 2>/dev/null; sleep .3; [ -z "$(sentry $I)" ] && ok "box killed: sandbox stopped too" || no "box killed" "still running"; box clean; r=$(box trace $I); want "box killed: closed by clean" "$r" "interrupted: box itself was stopped"

echo "-- lost events and floods"
box run --container --allow lost-events $IMG sh -c 'sleep 1; i=0; while [ $i -lt 700 ]; do /bin/true; i=$((i+1)); done; sleep 1.5' >/dev/null 2>&1 & sleep .7; I=$(newest); w=$(watcher); kill -STOP $w; sleep 4; kill -CONT $w; wait; r=$(box trace $I)
n=$(echo "$r" | grep -c ' exec '); l=$(echo "$r" | awk '/LOST/{s+=$3}END{print s+0}'); # 703 launches; exits are counted when lost, but not kept, so lost may be higher than the launches missing
[ $n -lt 703 ] && [ $((n+l)) -ge 703 ] && ok "stalled watcher: $n of 703 launches kept, $l lost events reported" || no "stalled watcher" "$n kept, $l lost"
box run --container $IMG sh -c 'x=$(head -c 120000 /dev/zero | tr "\0" a); /bin/true $x $x $x; /bin/true end' 2>/dev/null; r=$(box trace); echo "$r" | grep -qE 'LOST|aaaa.* \.\.\.' && ok "oversized launch is shown or reported lost ($(echo "$r"|grep -c LOST) lost line)" || no "oversized launch" "$(echo "$r"|cut -c1-200)"
box run --container --trace-files --time 12s $IMG sh -c 'while :; do : < /etc/hostname; done' >/dev/null 2>&1; I=$(newest); s=$(stat -c %s $H/$I.jsonl); r=$(box trace $I | tail -4); [ $s -lt 17000000 ] && ok "flood: history stops at $((s>>20)) MB" || no "flood" "$s"; echo "$r" | sed 's/^/info  /'

echo "-- the watcher itself"
box run --container $IMG sleep 4 & sleep 1; w=$(watcher); u=$(awk '/^Uid/{print $2}' /proc/$w/status); c=$(awk '/^CapEff|^CapPrm/{printf $2}' /proc/$w/status); echo "info  uid $u, memory $(awk '/VmRSS/{print int($2/1024)}' /proc/$w/status) MB, root $(readlink /proc/$w/root), files: $(ls -l /proc/$w/fd | awk '{print $NF}' | grep -vE '^[0-9]*$|anon' | sort -u | tr '\n' ' ')"
[ $u -ge 1900000000 ] && [ $c = 00000000000000000000000000000000 ] && [ "$(readlink /proc/$w/root)" = /var/lib/box/empty ] && [ "$(readlink /proc/$w/ns/net)" != "$(readlink /proc/self/ns/net)" ] && ok "no privileges, files or network" || no "watcher privileges" "$u $c"
wait; box run --container $IMG sleep 3 2> "$W/err" & sleep 1; kill -9 $(watcher); wait; want "a dead watcher ends the run" "$(cat "$W/err")" "killed by rule watcher"
for i in 1 2 3 4 5 6 7 8; do box run --container --net internet $IMG sh -c "/bin/echo run$i; nc -w1 10.0.0.$i 80" >/dev/null 2>&1 & done; wait
m=0; for f in $(ls -t $H/*.jsonl | head -8); do i=$(grep -o '"run[1-8]"' $f | head -1 | tr -dc 1-8); [ "$(grep -o '10\.0\.0\.[0-9]:80"' $f | sort -u)" = "10.0.0.$i:80\"" ] && m=$((m+1)); done; [ $m = 8 ] && ok "8 at once: each history holds only its own" || no "8 at once" "$m of 8"
sleep .3; [ -z "$(watcher)" ] && ok "no watcher left behind" || no "watcher left behind" "$(watcher)"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
