#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Ready sandboxes must behave like ordinary ones and never be used twice. Needs root and box on the PATH.
IMG=alpine:3.22; PY=python:3.13-alpine; W=$(mktemp -d); pass=0; fail=0
[ "$(box ready | cut -c1-10)" = "none ready" ] || { echo "there are ready sandboxes already; not touching them"; exit 2; }
trap 'box ready --stop >/dev/null; rm -rf "$W"' EXIT
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
is(){ [ "$2" = "$3" ] && ok "$1" || no "$1" "wanted '$3', got '$(echo "$2" | tail -3 | cut -c1-300)'"; }
has(){ case "$2" in *"$3"*) ok "$1";; *) no "$1" "wanted '$3', got '$(echo "$2" | tail -3 | cut -c1-300)'";; esac; }
full(){ for i in $(seq 100); do [ "$(box ready | awk '/ ready for/{s+=$1}END{print s+0}')" -ge $1 ] && return; sleep .1; done; echo "info  not back to $1 ready"; }
latest(){ box trace -l | head -1 | cut -d' ' -f1; }
used="test -e /.box-start && echo ready || echo cold"
box run --container $IMG true; box run --container $PY true

echo "-- like an ordinary run"
before=$(latest); box ready -n 3 --container $IMG >/dev/null || exit 1
is "waiting ones are not listed as runs" "$(box ps | tail -n +2)$(latest)" "$before"
is "a run uses one" "$(box run --container $IMG sh -c "$used")" ready; full 3
is "other options do not" "$(box run --container --memory 300m $IMG sh -c "$used") $(box run --container --net internet $IMG sh -c "$used") $(box run --container --trace-files $IMG sh -c "$used")" "cold cold cold"
is "variables, folder and process 1" "$(box run --container -e A='x y' -w /new/dir $IMG sh -c 'echo $A $PWD $$')" "x y /new/dir 1"; full 3
box run --container $IMG sh -c 'exit 7'; is "exit code" $? 7; full 3
o=$(box run --container $IMG nosuch 2>&1); is "program not found" $? 127; full 3
is "separate output and errors" "$(box run --container $IMG sh -c 'echo out; echo err >&2' 2>/dev/null)" out; full 3
is "no input without -i" "$(echo secret | box run --container $IMG cat)" ""; full 3
head -c 20000000 /dev/urandom >$W/big; is "20 MB in and out with -i" "$(box run --container -i $IMG cat <$W/big | md5sum)" "$(md5sum <$W/big)"; full 3
is "--entrypoint" "$(box run --container --entrypoint /bin/echo $IMG hello)" hello; full 3
is "the image's own command" "$(echo 'echo from the shell' | box run --container -i $IMG)" "from the shell"; full 3
has "history starts with the program" "$(box run --container $IMG echo marker >/dev/null; box trace $(latest) | sed -n 2p)" "echo marker"; full 3
has "and has no trace of the waiting" "$(box trace --json $(latest) | grep -c box-start)" 0
s=$(date +%s%N); box run --container $IMG true; e=$(( ($(date +%s%N)-s)/1000000 )); echo "info  one run: $e ms"; full 3

echo "-- stopping"
s=$(date +%s); box run --container --time 2s $IMG sleep 30 2>$W/e; is "time limit" "$? $(( $(date +%s)-s<5 ))" "124 1"; has "  with its message" "$(cat $W/e)" "out of time"; full 3
box run --container $IMG sh -c 'trap "echo caught; exit 5" INT; while :; do sleep .1; done' >$W/o & p=$!; sleep 1; kill -INT $p; wait $p; is "Ctrl-C reaches the program" "$? $(cat $W/o)" "5 caught"; full 3
box run --container $IMG sleep 77 & p=$!; sleep .7; i=$(latest); kill -9 $p; wait $p 2>/dev/null; sleep .7; pgrep -f "runsc-sandbox.*$i" >/dev/null && no "box run killed" "sandbox still running" || ok "box run killed: sandbox stopped"; has "  and the history says so" "$(box trace $i | tail -1)" interrupted; full 3
box run --container $IMG sleep 77 & p=$!; sleep .7; i=$(latest); has "a run is listed" "$(box ps)" "$i"; box stop $i >/dev/null; wait $p; pgrep -f "runsc-sandbox.*$i" >/dev/null && no "box stop" "still running" || ok "box stop"; full 3

echo "-- protection"
box run --container $IMG sh -c 'echo x >/left; echo x >/tmp/left; sleep 100 & '; full 3
is "nothing is left for the next runs" "$(for k in 1 2 3 4; do box run --container $IMG sh -c 'ls /left /tmp/left 2>/dev/null; ps | grep "[s]leep 100"'; done)" ""; full 3
is "the waiting program cannot be changed" "$(box run --container $IMG sh -c '(echo x >>/.box-start) 2>/dev/null && echo changed; rm /.box-start 2>/dev/null && echo removed')" ""; full 3
for k in $(seq 12); do box run --container $IMG sh -c 'echo >>/tmp/n; wc -l </tmp/n; hostname' >$W/c$k & done; wait
is "12 at once with 3 ready: each has its own" "$(cat $W/c* | sort -u | wc -l) $(cat $W/c* | grep -c '^1$')" "13 12"
box ready --container --strict $IMG >/dev/null; is "--strict" "$(box run --container --strict $IMG sh -c "$used; id -u; (echo >/x) 2>/dev/null && echo written")" "ready
65534"
box ready --container --only-program /bin/busybox $IMG >/dev/null
has "--only-program lets its program run" "$(box run --container --only-program /bin/busybox $IMG sh -c 'ls /; echo fine')" fine; sleep 1
box run --container --only-program /bin/busybox $IMG sh -c 'cp /bin/busybox /tmp/x; /tmp/x true; sleep 3; echo SURVIVED' >$W/o 2>&1; is "and nothing else" "$? $(grep -c SURVIVED $W/o)" "123 0"
is "--only-program together with --strict" "$(box run --container --strict --only-program /bin/busybox $IMG sh -c 'ls / >/dev/null; (echo x >/n) 2>/dev/null; ls /n 2>/dev/null; echo fine' 2>&1)" fine
box ready --container --only-program /bin/busybox $PY >/dev/null; is "the command you give may start, as in an ordinary run" "$(box run --container --only-program /bin/busybox $PY python3 -c 'print("fine")' 2>&1)" fine
box ready --container $PY >/dev/null; box run --container $PY python3 -c 'import ctypes,time; ctypes.CDLL(None).ptrace(0,0,0,0); time.sleep(3); print("SURVIVED")' >$W/o 2>&1; is "the ptrace rule" "$? $(grep -c SURVIVED $W/o)" "123 0"
box ready --stop >/dev/null; box ready --container $IMG >/dev/null; chmod 700 /run/box/ready; is "other users cannot use one" "$(python3 -I -c "
import os,socket,glob
p=glob.glob('/run/box/ready/*/*')[0]; os.setuid(65534)
try: socket.socket(socket.AF_UNIX).connect(p); print('connected')
except PermissionError: print('refused')")" refused

box ready --stop >/dev/null; box ready -n 2 --container $IMG >/dev/null
watcher(){ for p in $(pgrep -f '^box-helper watch'); do ls -l /proc/$p/fd 2>/dev/null | grep -q "history/$1" && echo $p; done; }
box run --container $IMG sh -c 'sleep 5; echo SURVIVED' >$W/o 2>&1 & p=$!; sleep .7; i=$(latest); kill -9 $(watcher $i); wait $p; is "watcher killed: sandbox stopped" "$? $(grep -c SURVIVED $W/o)" "123 0"; full 2
box run --container $IMG sh -c 'sleep .5; i=0; while [ $i -lt 3000 ]; do /bin/true; i=$((i+1)); done; echo SURVIVED' >$W/o 2>&1 & p=$!; sleep .4; i=$(latest); w=$(watcher $i); kill -STOP $w; wait $p; c=$?; kill -CONT $w 2>/dev/null; is "watcher frozen: sandbox stopped" "$c $(grep -c SURVIVED $W/o)" "123 0"
sleep 1; n=$(box ready | awk '{print $1}'); kill -9 $(pgrep -f '^box-helper watch' | head -1); sleep 1; is "one whose watcher died while waiting is given up" "$(box ready | awk '{print $1}')" $((n-1))

echo "-- keeping them"
pkill -9 -f 'runsc-sandbox' ; sleep 1; is "a dead one is not used" "$(box run --container $IMG echo works) $(box ready | cut -c1-4)" "works none"
box ready --container --net internet $IMG >/dev/null
cp -a /usr/local/bin/box $W/box; is "an updated box does not use older ones" "$($W/box run --container --net internet $IMG sh -c "$used")" cold
box ready -n 4 --container $IMG >/dev/null; for k in 1 2 3; do box run --container $IMG true; done; box ready --stop >/dev/null; sleep 1.5
is "stop also ends replacements" "$(box ready | cut -c1-10) $(ls /run/box/runs | wc -l) $(ls /var/lib/box/history | grep -c unused)" "none ready 0 0"
mkdir $W/bin; R=$(command -v iptables-restore); printf '#!/bin/bash\nin=$(cat); [ -e %s/broken ] && [[ $in != *"-X "* ]] && { echo "made to fail" >&2; exit 1; }\necho "$in" | exec %s "$@"\n' $W $R >$W/bin/iptables-restore; chmod +x $W/bin/iptables-restore
net="--net internet $IMG"; PATH=$W/bin:$PATH box ready -n 2 --container $net >/dev/null; touch $W/broken
is "no warning while one is left" "$(box run --container $net echo a 2>&1)" a; box run --container $net true; sleep 1
o=$(box ready); is "failed replacements are listed" "$(echo "$o" | grep -c missing)" 2; has "  with the reason" "$o" "made to fail"
is "a run still works, with a warning" "$(box run --container $net echo works 2>$W/e) $(grep -c 'Replacements are failing' $W/e)" "works 1"
rm $W/broken; full 2; is "they come back by themselves" "$(box ready | grep -c '2 ready') $(box ready | grep -c missing)" "1 0"; is "and work" "$(box run --container $net sh -c "$used" 2>&1)" ready
touch $W/broken; box run --container $net true; sleep 1; box ready --stop >/dev/null; sleep 1; rm $W/broken; sleep 2
is "stop ends the retries too" "$(box ready | cut -c1-10) $(pgrep -fc '^/proc/self/exe hold') $(ls /run/box/runs | wc -l)" "none ready 0 0"
[ -z "$(iptables -S | grep BOX)" ] && ok "no rules left" || no "rules left" "$(iptables -S | grep BOX | head -2)"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
