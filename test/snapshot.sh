#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Functions that start from a saved copy. Needs root and box on the PATH, and fakedns.
cd "$(dirname "$0")"; PY=python:3.13-slim; W=$(mktemp -d /tmp/boxsnap.XXXX); pass=0; fail=0; S=/var/lib/box/snapshots
[ "$(box ready | cut -c1-10)" = "none ready" ] || { echo "there are ready sandboxes already; not touching them"; exit 2; }
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
is(){ [ "$2" = "$3" ] && ok "$1" || no "$1" "wanted '$3', got '$(echo "$2" | tail -3 | cut -c1-400)'"; }
want(){ case "$2" in *"$3"*) ok "$1";; *) no "$1" "wanted '$3', got '$(echo "$2" | tail -3 | cut -c1-400)'";; esac; }
trap 'box ready --stop >/dev/null; rm -rf $W' EXIT; C=$W/code; mkdir $C
latest(){ box trace -l | head -1 | cut -d' ' -f1; }
cat >$C/app.py <<'P'
import sys, os, json, socket, time, threading, ssl, uuid
import tag
print("loading", file=sys.stderr); ssl.RAND_bytes(8); open("/tmp/made","w").write("while loading"); n=[0]
def count():
    while True: n[0]+=1; time.sleep(.01)
threading.Thread(target=count, daemon=True).start()
s=sys.stdin.buffer.read(); a=n[0]; time.sleep(.1)
print(json.dumps({"size":len(s),"start":s[:20].decode(),"files":sorted(os.listdir("/tmp")),"thread":n[0]>a,"key":ssl.RAND_bytes(8).hex(),"ids":[os.getpid(),os.getuid()],"name":socket.gethostname()==open("/etc/hostname").read().strip(),"env":os.environ.get("A"),"clock":abs(time.time()-float(os.environ.get("T") or 0))<4, "tag":tag.v}))
open("/tmp/left","w"); sys.exit(int(s[:1]=="7" or s[:1]==b"7")*7)
P
echo 'v=1' >$C/tag.py; b="box run --code $C --snapshot"; f(){ python3 -I -c 'import json,sys; print(*[json.loads(l).get(sys.argv[1]) for l in sys.stdin if l[:1]=="{"])' $1; }

echo "-- one saved copy, many runs"
r=$(echo one | $b -i $PY python3 app.py 2>$W/e); want "the first run loads it" "$(cat $W/e)" "loading the function once"; is "and answers" "$(echo "$r" | f start | xargs)" one
r=$(for i in 2 3 4; do echo $i | $b -i $PY python3 app.py 2>$W/e$i; done); is "the next ones do not load again" "$(cat $W/e2 $W/e3 $W/e4)" ""; is "each gets its own input" "$(echo "$r" | f start | xargs)" "2 3 4"
is "each starts from the same files, with nothing from the others" "$(echo "$r" | f files | sort -u)" "['made'] ['made'] ['made']"
is "threads go on, same process and user, own host name" "$(echo "$r" | f thread | xargs) $(echo "$r" | f ids | xargs) $(echo "$r" | f name | xargs)" "True True True [1, 65534] [1, 65534] [1, 65534] True True True"
is "no two share random numbers" "$(echo "$r" | f key | tr ' ' '\n' | sort -u | wc -l)" 3
echo 7 | $b -i $PY python3 app.py >/dev/null; is "exit code" $? 7
is "no input without -i" "$(echo secret | $b $PY python3 app.py | f size)" 0
head -c 20000000 /dev/zero | tr '\0' z >$W/big; is "20 MB of input" "$($b -i $PY python3 app.py <$W/big | f size)" 20000000
is "16 at once" "$(for i in $(seq 16); do echo $i | $b -i $PY python3 app.py & done | f key | tr ' ' '\n' | sort -u | wc -l)" 16

echo "-- when to load again"
r=$(echo x | $b -i -e A=1 $PY python3 app.py 2>$W/e; echo x | $b -i -e A=2 $PY python3 app.py 2>>$W/e); is "other variables: another copy" "$(echo "$r" | f env) $(grep -c 'once' $W/e)" "1 2 2"
echo 'v=2' >$C/tag.py; is "changed code: another copy" "$(echo x | $b -i $PY python3 app.py 2>$W/e | f tag) $(grep -c once $W/e)" "2 1"
r=$(echo x | $b -i -e T=$(date +%s) $PY python3 app.py 2>/dev/null; sleep 5); d=$(ls -td $S/*-* | head -1); is "the clock is right" "$(echo "$r" | f clock)" True
for i in 1 2 3 4 5; do echo $i | $b -i -e N=1 $PY python3 app.py >>$W/five 2>>$W/five.e & done; wait; is "five first runs at once load it once" "$(f start <$W/five | tr ' ' '\n' | grep -c .) $(grep -c once $W/five.e)" "5 1"
k=$(ls -td $S/*-* | head -1); mv $k ${k%-*}-$(( $(date +%s)-90000 )); echo x | $b -i -e N=1 $PY python3 app.py 2>$W/e >/dev/null; is "after a day it is loaded again" "$(grep -c once $W/e)" 1

echo "-- programs that cannot be saved"
r=$($b $PY python3 -c 'print("hi")' 2>&1); want "never reads input" "$? $r" "ended without waiting for input"
r=$($b $PY python3 -c 'import nosuch' 2>&1); want "fails while loading: its own message" "$r" "No module named"; want "  and box's" "$r" "did not load (exit code 1)"
for a in "--container" "-t"; do box run $a --snapshot $PY true >/dev/null 2>&1; is "refused with $a" $? 2; done
is "failed ones leave no copy" "$(ls $S | grep -c new-)" 0

echo "-- still protected"
r=$(echo x | $b -i $PY python3 -c 'import sys,ctypes,time; sys.stdin.read(); ctypes.CDLL(None).ptrace(0,0,0,0); time.sleep(2); print("SURVIVED")' 2>&1); is "the ptrace rule" "$? $(echo "$r" | grep -c SURVIVED)" "123 0"
r=$(echo x | $b -i --only-program /bin/true $PY python3 -c 'import sys,os; sys.stdin.read(); os.system("ls"); import time; time.sleep(2); print("SURVIVED")' 2>&1); is "--only-program" "$? $(echo "$r" | grep -c SURVIVED)" "123 0"
s=$(date +%s); echo x | $b -i --time 2s $PY python3 -c 'import sys,time; sys.stdin.read(); time.sleep(50)' 2>/dev/null; is "the time limit" "$? $(( $(date +%s)-s<8 ))" "124 1"
r=$(echo x | $b -i $PY python3 -c 'import sys
sys.stdin.read(); a=[]
while 1: a.append(bytearray(1<<20))' 2>&1); is "the memory limit" $? 137
N='import sys,socket
sys.stdin.read()
for a in ("1.1.1.1","169.254.169.254","10.0.0.1"):
    try: socket.create_connection((a,80),2); print(a)
    except OSError: pass
try: print(socket.gethostbyname("good.test-site.com"))
except OSError: print("none")'; ${FAKEDNS:-/tmp/fakedns} >/dev/null 2>&1 & F=$!; sleep .3
is "network: internet only, with names" "$(for i in 1 2; do echo | $b -i --net internet --dns 127.0.0.1:5399 $PY python3 -c "$N" 2>/dev/null; done | xargs)" "1.1.1.1 1.1.1.1 1.1.1.1 1.1.1.1"; kill $F
echo x | $b -i $PY python3 -c 'import sys,os; sys.stdin.read(); os.system("/bin/echo marker")' >/dev/null 2>&1; r=$(box trace); want "the history says where it began" "$r" "loaded   from a copy saved"; want "  and what it did" "$r" "echo marker"
is "copies are for root only" "$(stat -c %a $S)" 700

echo "-- ready"
echo x | $b -i $PY python3 app.py >/dev/null 2>&1; box ready -n 2 --snapshot --code $C $PY python3 app.py >/dev/null || no "box ready" ""
r=$(for i in 1 2 3; do s=$(date +%s%N); echo r$i | $b -i $PY python3 app.py; echo "info  took $(( ($(date +%s%N)-s)/1000000-100 )) ms" >&2; sleep .6; done); is "loaded and waiting" "$(echo "$r" | f start | xargs) $(echo "$r" | f files | sort -u)" "r1 r2 r3 ['made'] ['made'] ['made']"
is "their keys differ too" "$(echo "$r" | f key | tr ' ' '\n' | sort -u | wc -l)" 3; box trace | grep -q loaded && ok "their history says so" || no "history" "$(box trace)"
is "another command does not use them" "$(echo x | $b -i $PY python3 -c 'import sys; print(sys.stdin.read())' 2>/dev/null | head -1; box ready | cut -c1-9)" "x
  2 ready"; box ready --stop >/dev/null

echo "-- other languages"
o(){ n=$1; shift; r=$(for i in 1 2; do echo in$i | timeout 60 $b -i --time 20s "$@" 2>$W/o$i; done | xargs); [ "$r $(cat $W/o2)" = "got in1 got in2 " ] && ok "$n" || no "$n" "$r $(cat $W/o1 $W/o2 | tail -3)"; }
o "Node, reading as a stream" node:22-slim node -e 'require("https");let d="";process.stdin.on("data",x=>d+=x).on("end",()=>console.log("got",d.trim()))'
o "Node, reading at once" node:22-alpine node -e 'console.log("got",require("fs").readFileSync(0,"utf8").trim())'
o "Ruby" ruby:3-alpine ruby -e 'require "openssl"; puts "got #{STDIN.read.strip}"'
o "PHP" php:8-cli-alpine php -r 'echo "got ".trim(stream_get_contents(STDIN))."\n";'
o "shell" alpine:3.22 sh -c 'read a; echo got $a'
o "Java" --memory 1g eclipse-temurin:21-jdk-alpine sh -c 'cd /tmp; echo "class A{public static void main(String[] x)throws Exception{System.out.println(\"got \"+new String(System.in.readAllBytes()).trim());}}" >A.java; exec java -XX:-UsePerfData A.java'
is "nothing left behind" "$(ls /run/box/runs /var/lib/box/launchers | grep -v : | grep -c .) $(pgrep -fc 'runsc-sandbox')" "0 0"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
