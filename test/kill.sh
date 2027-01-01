#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Misbehaving programs must be stopped and normal ones must not. Needs root, gcc, and box on the PATH.
cd "$(dirname "$0")"; IMG=alpine:3.22; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; pass=0; fail=0
gcc -O2 -static -o "$W/act" tools/act.c || exit 1; box run --container $IMG true || exit 1
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
act(){ f=$1; shift; box run --container -i $f $IMG sh -c 'cat >/tmp/act; chmod +x /tmp/act; exec /tmp/act "$@"' - "$@" <"$W/act" 2>&1; }
# Each case runs on its own and leaves "exit code, output, history" in a file.
go(){ n=$1; shift; ( o=$("$@" 2>&1); c=$?; i=$(echo "$o" | sed -n 's/.*box trace \([0-9a-f]*\)$/\1/p'); { echo "exit=$c"; echo "$o"; [ -n "$i" ] && box trace "$i" | cut -c1-300; } >"$W/$n" ) & }
stopped(){ r=$(cat "$W/$1"); case "$r" in *$'\nSURVIVED'*) no "$1" "kept running";; *exit=123*"KILL "*"$2:"*) ok "stopped: $1 ($2)";; *) no "$1" "$(echo "$r"|tail -3)";; esac; }
fine(){ r=$(cat "$W/$1"); case "$r" in *exit=0*$2*) ok "left alone: $1";; *) no "$1" "$(echo "$r"|head -3|cut -c1-300)";; esac; }
pids(){ pgrep -f "^box-helper ($1)"; }

echo "-- misbehaving programs"
for a in traceme attach readother; do go $a act "" $a; go strict-$a act "--strict" $a; done
go launch-burst act --strict many 300 0
go other-program box run --container --only-program /bin/busybox $IMG sh -c '/bin/busybox true; cat /usr/bin/ssl_client >/tmp/x; chmod +x /tmp/x; /tmp/x; sleep 2; echo SURVIVED'
go swapped-program box run --container --only-program /bin/busybox --only-program /tmp/p $IMG sh -c 'cp /usr/bin/ssl_client /tmp/p; /tmp/p; sleep 2; echo SURVIVED'
go in-memory-program act "--only-program /bin/busybox --only-program /tmp/act" memfd
go oversized-launch box run --container $IMG sh -c 'x=$(head -c 120000 /dev/zero | tr "\0" a); /bin/true $x $x; /bin/true; sleep 2; echo SURVIVED'
wait
for a in traceme attach readother; do stopped $a ptrace; stopped strict-$a ptrace; done
stopped launch-burst launch-rate; stopped other-program program; stopped swapped-program program; stopped in-memory-program program; stopped oversized-launch lost-events

echo "-- box's own parts failing"
one(){ box run --container $IMG sh -c 'sleep 9; echo SURVIVED' >"$W/o" 2>&1 & B=$!; sleep .8; I=$(box trace -l | head -1 | cut -d' ' -f1); }
t(){ s=$(date +%s%N); wait $B 2>/dev/null; c=$?; echo $(( ($(date +%s%N)-s)/1000000 )); }
gone(){ sleep .2; pgrep -f "runsc-sandbox.*$I" >/dev/null && no "$1" "sandbox still running" || ok "$1"; }
one; kill -9 $(pids watch); ms=$( t ); gone "watcher killed: sandbox stopped"; box trace $I | grep -q 'watcher: it stopped' && ok "  and the history says so" || no "history" "$(box trace $I|tail -1)"
one; p=$(pids watch); kill -STOP $p; wait $B; gone "watcher frozen: sandbox stopped"; kill -CONT $p 2>/dev/null; box trace $I | grep -q 'stopped responding' && ok "  and the history says so" || no "history" "$(box trace $I|tail -1)"
one; kill -9 $B; wait $B 2>/dev/null; gone "box killed: sandbox stopped"
box clean; one; kill -9 $(pids guard); wait $B; gone "guard killed: sandbox stopped"; box trace $I | grep -q 'guard failed' && ok "  and the history says so" || no "history" "$(box trace $I|tail -1)"
one; g=$(pids guard); echo "info  guard: uid $(awk '/^Uid/{print $2}' /proc/$g/status), capabilities $(awk '/^CapEff/{print $2}' /proc/$g/status) (20 = kill only), $(awk '/VmRSS/{print int($2/1024)}' /proc/$g/status) MB"; kill $B; wait $B

echo "-- normal programs, all at once to keep the server busy"
go read-own-memory act "" readself
go allowed-ptrace act "--allow ptrace" traceme
go allowed-burst act "--strict --allow launch-rate" many 300 0
go steady-launches act --strict many 400 6
go standard-burst act "" many 1500 0
go listed-programs box run --container --only-program /bin/busybox $IMG sh -c 'ls >/dev/null; date >/dev/null; echo FINE'
go many-files box run --container --trace-files python:3.13-alpine python3 -c 'import os
for i in range(60000): os.close(os.open("/etc/hostname",0))
print("FINE")'
go python-build box run --container python:3.13-alpine sh -c 'export PYTHONPYCACHEPREFIX=/tmp/c; python3 -m compileall -q -f -j 4 /usr/local/lib/python3.13/json /usr/local/lib/python3.13/asyncio /usr/local/lib/python3.13/email && python3 -m venv --without-pip /tmp/v && /tmp/v/bin/python -c "import multiprocessing as m; print(sum(m.Pool(4).map(abs, range(1000))) and \"FINE\")"'
go go-std-build box run --container -e HOME=/tmp --memory 3g golang:1.25-alpine sh -c 'go build -a net/http && echo FINE'
go node-workers box run --container node:22-alpine node -e 'const {execFileSync:x}=require("child_process"),{Worker:W}=require("worker_threads");for(let i=0;i<100;i++)x("true");let n=0;for(let i=0;i<4;i++)new W("1",{eval:true}).on("exit",()=>{if(++n==4)console.log("FINE")})'
go postgres-load box run --container --user postgres -e POSTGRES_PASSWORD=x postgres:17-alpine sh -c 'docker-entrypoint.sh postgres >/dev/null 2>&1 & for i in $(seq 60); do sleep 1; pgbench -h 127.0.0.1 -U postgres -i -q postgres >/dev/null 2>&1 && break; done; PGPASSWORD=x pgbench -h 127.0.0.1 -U postgres -c 4 -T 3 postgres >/dev/null 2>&1 && echo FINE'
go udp-stream box run --container --net internet python:3.13-alpine python3 -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for i in range(50000): s.sendto(b"x",("9.9.9.9",9999))
print("FINE")'
wait
for a in read-own-memory allowed-burst steady-launches standard-burst listed-programs many-files python-build go-std-build node-workers postgres-load udp-stream; do fine $a FINE; done; fine allowed-ptrace SURVIVED

echo "-- time from the bad action to the last sign of life, 15 runs"
for i in $(seq 15); do v=$(act "" after | grep -E '^[0-9]+$' | tail -1); echo ${v:-0}; done | sort -n | tr '\n' ' '; echo "microseconds (0 = no output at all)"
sleep .3; [ -z "$(pids 'watch|guard')$(ls /run/box/runs)" ] && ok "nothing left behind" || no "left behind" "$(pids 'watch|guard')"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
