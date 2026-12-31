#!/bin/bash
# box with --kvm. Needs root, KVM and box on the PATH. To run any other test with KVM, put "kvm: true" in /etc/box/policy.yaml first.
cd "$(dirname "$0")"; IMG=alpine:3.22; PY=python:3.13-slim; W=$(mktemp -d /tmp/boxkvm.XXXX); pass=0; fail=0; L=${LIMIT:-60s}
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
is(){ [ "$2" = "$3" ] && ok "$1" || no "$1" "wanted '$3', got '$(echo "$2" | tail -3 | cut -c1-300)'"; }
trap 'rm -rf $W' EXIT; run(){ box run --kvm --time $L "$@"; }
if [ ! -e /dev/kvm ]; then
	r=$(box run --kvm $IMG true 2>&1); c=$?; case "$r" in *"no /dev/kvm"*) is "without KVM, --kvm says so and does not run" $c 125;; *) no "without KVM" "$r";; esac
	is "box check passes without KVM" "$(box check >/dev/null; echo $?)" 0
	echo "This server has no KVM, so nothing else can be tested."; exit $((fail>0))
fi
[ "$(box ready | cut -c1-10)" = "none ready" ] || { echo "there are ready sandboxes already; not touching them"; exit 2; }
trap 'box ready --stop >/dev/null; box session stop kvm-a >/dev/null 2>&1; box session stop kvm-b >/dev/null 2>&1; box session stop kvm-c >/dev/null 2>&1; box session forget kvm-t >/dev/null 2>&1; rm -rf $W' EXIT
box run $IMG true || exit 1; box run $PY true || exit 1

box run --kvm --time $L $IMG sleep 30 & P=$!; for i in $(seq 100); do p=$(pgrep -f runsc-sandbox | head -1); [ -n "$p" ] && [ "$(awk '/^Uid/{print $3}' /proc/$p/status 2>/dev/null)" = 65534 ] && ls -l /proc/$p/fd | grep -q kvm-vm && break; sleep .2; done
is "gVisor uses KVM" "$(ls -l /proc/$p/fd | grep -c 'anon_inode:kvm-vm$')" 1
is "it is nobody on the server, without privileges" "$(awk '/^Uid|^Gid/{print $2,$3,$4,$5}/^Cap(Prm|Eff|Bnd)/{print $2+0}' /proc/$p/status | xargs)" "65534 65534 65534 65534 65534 65534 65534 65534 0 0 0"
is "it keeps no way to make more virtual machines" "$(ls -l /proc/$p/fd | grep -c '/dev/kvm')" 0
kill $P; wait $P 2>/dev/null
is "without --kvm it does not" "$(box run --time $L $IMG sleep 8 & P=$!; sleep 4; p=$(pgrep -f runsc-sandbox | head -1); ls -l /proc/$p/fd | grep -c kvm; kill $P; wait $P 2>/dev/null)" 0
is "the program sees no /dev/kvm" "$(run $IMG sh -c 'ls /dev | grep kvm; id -u')" 65534
is "threads, programs and calculation" "$(run $PY python3 -c '
import threading, subprocess, hashlib
r=[]; t=[threading.Thread(target=lambda i=i: r.append(hashlib.sha256(bytes(1<<20)*(i+1)).hexdigest())) for i in range(8)]
[x.start() for x in t]; [x.join() for x in t]; print(len(set(r)), subprocess.check_output(["echo","fine"]).decode().strip())')" "8 fine"
is "a container" "$(run --container $IMG sh -c 'echo x >/etc/new && cat /etc/new' 2>&1 | grep -v denied)$(run --container --user 65534 $IMG sh -c 'echo y >/tmp/y; cat /tmp/y')" "y"
echo "-- rules and limits"
run $PY python3 -c 'import ctypes,time; ctypes.CDLL(None).ptrace(0,0,0,0); time.sleep(5); print("SURVIVED")' >$W/o 2>&1; is "the ptrace rule" "$? $(grep -c SURVIVED $W/o)" "123 0"
run $PY python3 -c 'a=[]
while 1: a.append(bytearray(1<<20))' >$W/o 2>&1; is "the memory limit" "$? $(grep -o '512 MB' $W/o)" "137 512 MB"
box run --kvm --time 5s $IMG sleep 60 2>/dev/null; is "the time limit" $? 124
gcc -O2 -o $W/break tools/break.c 2>/dev/null && { run $IMG sleep 30 2>$W/e & P=$!; sleep ${SETTLE:-1}; p=$(pgrep -f runsc-sandbox | head -1); for t in $(ls /proc/$p/task); do $W/break $t 59 >$W/b; [ $? = 0 ] && break; done; wait $P; is "gVisor itself starts a program: killed and reported" "$? $(grep -c 'rule gvisor' $W/e)" "123 1"; }
echo "-- copies"
mkdir $W/f; printf 'import json, sys, os\nx = os.urandom(4).hex()\nprint("hello", json.load(sys.stdin)["name"])\n' >$W/f/app.py
f(){ echo "{\"name\":\"$1\"}" | box run $2 --time $L -i --snapshot --code $W/f $PY python3 app.py 2>$W/e; }
is "--snapshot: first run" "$(f Ana --kvm) $(grep -c 'loading the function' $W/e)" "hello Ana 1"; is "  from the copy" "$(f Eva --kvm) $(grep -c 'loading the function' $W/e)" "hello Eva 0"
is "  not used without --kvm" "$(f Eva) $(grep -c 'loading the function' $W/e)" "hello Eva 1"
box ready --kvm --container $IMG >/dev/null; used='test -e /.box-start && echo ready || echo cold'
is "box ready: only runs with --kvm use it" "$(box run --container $IMG sh -c "$used") $(box run --kvm --container $IMG sh -c "$used")" "cold ready"; box ready --stop >/dev/null
s(){ box session run --keep --time $L --code $W/$1 $2 python3 main.py; }; mkdir $W/1 $W/2; echo 'x = 41' >$W/1/main.py; echo 'x += 1; print(x)' >$W/2/main.py
box session start --kvm --name kvm-a $PY >/dev/null; s 1 kvm-a; box session copy --name kvm-b kvm-a >/dev/null; is "a session and its copy" "$(s 2 kvm-a) $(s 2 kvm-b)" "42 42"
box session save kvm-a kvm-t >/dev/null; box session start --from kvm-t --name kvm-c >/dev/null; is "a saved session" "$(s 2 kvm-c)" 43
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
