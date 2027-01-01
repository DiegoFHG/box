#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Results for programs (--json), the writable folder (--work) and files handed back (--out), and many starts at once.
# Needs root, python3, box on the PATH and fakedns.
cd "$(dirname "$0")"; IMG=alpine:3.22; PY=python:3.13-slim; W=$(mktemp -d /tmp/boxjson.XXXX); pass=0; fail=0
[ "$(box ready | cut -c1-10)" = "none ready" ] || { echo "there are ready sandboxes already; not touching them"; exit 2; }
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
is(){ [ "$2" = "$3" ] && ok "$1" || no "$1" "wanted '$3', got '$(echo "$2" | tail -3 | cut -c1-400)'"; }
${FAKEDNS:-/tmp/fakedns} >/dev/null 2>&1 & F=$!
trap 'kill $F 2>/dev/null; box ready --stop >/dev/null; rm -rf $W' EXIT
g(){ python3 -I -c 'import json,sys; d=json.loads(open(sys.argv[1]).read()); print(eval(sys.argv[2]))' $W/r "$1"; } # look into the last result
r(){ box run --json "$@" >$W/r 2>$W/e; echo $? >$W/c; }
fresh(){ rm -rf $W/out; mkdir $W/out; }
box run $IMG true || exit 1; box run $PY true || exit 1

echo "-- why it ended"
r $PY python3 -c 'import sys; print("a<b"); print("é", file=sys.stderr); sys.exit(3)'; is "output, errors, exit code" "$(g '[d["ended"],d["exit_code"],d["stdout"],d["stderr"],d["network"]]') $(cat $W/c) $(wc -l <$W/r)" "['finished', 3, 'a<b\n', 'é\n', 'off'] 3 1"
r $IMG sh -c 'exit 124'; is "a program's own 124 is not a timeout" "$(g '[d["ended"],d["exit_code"]]')" "['finished', 124]"
r --time 1s $IMG sh -c 'echo begun; sleep 9'; is "timeout, with what it wrote before" "$(g '[d["ended"],d["exit_code"],d["stdout"],0.9<d["seconds"]<3]') $(cat $W/c)" "['timeout', None, 'begun\n', True] 124"
r --memory 200m $PY python3 -c 'x=[bytearray(10**7) for _ in range(100)]'; is "memory" "$(g '[d["ended"],d["peak_memory_mb"]]') $(cat $W/c)" "['memory', 200] 137"
r $PY python3 -c 'import ctypes,time; ctypes.CDLL(None).ptrace(0,0,0,0); time.sleep(2)'; is "a rule" "$(g '[d["ended"],"ptrace" in d["message"]]') $(cat $W/c)" "['killed_by_rule', True] 123"
r $IMG nosuch; is "no such program, and nothing is left behind" "$(g '[d["ended"],"cleanup" in d["message"]]') $(cat $W/c) $(ls /run/box/runs)" "['not_started', False] 127 "
r nosuch.invalid/x; is "no such image" "$(g '[d["ended"],"run" in d]') $(cat $W/c)" "['box_failed', False] 125"
box run --json $IMG sleep 9 >$W/r & P=$!; sleep 1; kill $P; wait $P; is "stopped from outside" "$(g 'd["ended"]')" stopped
r $IMG sh -c 'for i in $(seq 300); do /bin/true; done; /bin/echo done'; is "300 short programs are reported, not killed" "$(g '[d["ended"],d["stdout"],len(d["warnings"])]')" "['finished', 'done\n', 1]"
r --allow-net good.test-site.com:80 --dns 127.0.0.1:5399 $PY python3 -c 'import socket
for a in ("bad.evil.com",80),("9.9.9.9",80),("bad.evil.com",80):
    try: socket.create_connection(a,1)
    except OSError: pass'; is "blocked places are named once" "$(g '[d["network"],sorted(d["blocked"])]')" "['only good.test-site.com:80', ['9.9.9.9:80: blocked', 'bad.evil.com: not on the list']]"

echo "-- long output"
r $PY python3 -c 'import sys; print("S"+"x"*20478+"E",end="")'; is "20 KB arrive whole" "$(g '[len(d["stdout"]),"output_cut" in d]')" "[20480, False]"
r $PY python3 -c 'import sys
print("START"); [print("line",i) for i in range(500000)]; print("END"); print("short",file=sys.stderr)'
is "more is shortened to its start and end" "$(g '[d["stdout"][:5],d["stdout"][-4:],len(d["stdout"])<21000,d["stderr"],d["output_cut"]["stdout_bytes"]]')" "['START', 'END\n', True, 'short\n', 5888900]"
is "box logs has all of it" "$(box logs $(g 'd["run"]') | md5sum)" "$( (echo START; seq -f 'line %.0f' 0 499999; echo END) | md5sum)"
r $PY python3 -c 'import os; os.write(1,b"\xff\x00\x1b[31m"+"é".encode()*20000)'; is "any bytes make valid JSON" "$(g '[d["stdout"][:3],d["ended"]]')" "['�\x00\x1b', 'finished']"

echo "-- the writable folder"
C=$W/code; mkdir -p $C/lib; echo 'import lib.m,os; open("result.csv","w").write("x"); open("lib/m.py","a").write("#"); print(lib.m.x, os.getcwd())' >$C/app.py; echo 'x=5' >$C/lib/m.py; ln -s app.py $C/link; printf '#!/bin/sh\necho ran' >$C/run; chmod 700 $C/run
is "the code can write next to itself" "$(box run --work --code $C $PY sh -c 'python3 app.py; ls; ./run; cat link | wc -l')" "5 /work
app.py
lib
link
out
result.csv
run
ran
1"
is "the original stays as it was" "$(cat $C/lib/m.py; ls $C | wc -l)" "x=5
4"
is "without --code, and with -w" "$(box run --work $IMG sh -c 'pwd; echo a >b; cat b') $(box run --work -w sub/dir $IMG pwd)" "/work
a /work/sub/dir"
is "it stops at 256 MB" "$(box run --work --memory 1g $PY python3 -c 'f=open("x","wb")
try:
    while 1: f.write(bytes(1<<20))
except OSError as e: print(f.tell()>>20<=256, e.errno)')" "True 28"
is "history starts with the program" "$(box run --work $IMG echo marker >/dev/null; box trace $(box trace -l | head -1 | cut -c1-12) | sed -n 2p | grep -c 'echo marker')" 1

echo "-- files handed back"
fresh; r --out $W/out --code $C $PY sh -c 'mkdir -p out/a/b; head -c 3000000 /dev/urandom >out/a/b/big; md5sum <out/a/b/big; echo "#!/bin/sh" >out/s; chmod 4777 out/s; : >out/empty; ln -s /etc/passwd out/link; mkfifo out/pipe; (sleep 5; echo late) & exit 4'
is "they arrive, and the exit code is the program's" "$(g '[d["exit_code"],d["stdout"][:32]=="'$(md5sum <$W/out/a/b/big | cut -c1-32)'",len(d["stdout"]),sorted((f["name"],f["bytes"]) for f in d["files"])]')" "[4, True, 36, [('a/b/big', 3000000), ('empty', 0), ('s', 10)]]"
is "only ordinary files, without special rights" "$(cd $W/out; find . -type f -printf '%P %m %u\n' | sort | tr '\n' ' '; find . ! -type f ! -type d; g 'len(d["warnings"])')" "a/b/big 644 root empty 644 root s 755 root 1"
o=$(box run --json --out $W/out $IMG true 2>&1); is "a folder with files in it is refused" "$? $(echo $o | grep -c 'not empty')" "2 1"
for x in /etc $W/none /var/lib/box; do box run --out $x $IMG true >/dev/null 2>&1; [ $? = 2 ] && ok "refused: --out ${x#$W/}" || no "refused: --out $x" accepted; done
fresh; is "output without --json is untouched" "$(box run --out $W/out $PY python3 -c 'import sys; sys.stdout.write("no newline"); open("out/f","w").write("1")' | od -c | head -1) $(cat $W/out/f)" "$(printf 'no newline' | od -c | head -1) 1"
fresh; r --time 1s --out $W/out $IMG sh -c 'echo x >out/f; echo said; sleep 9'; is "none after a timeout, and it says so" "$(g '[d["ended"],d["stdout"],len(d["warnings"])]') $(ls $W/out)" "['timeout', 'said\n', 1] "
fresh; box run --out $W/out $IMG sh -c 'trap "echo x >out/caught; exit 5" INT; while :; do sleep .1; done' & P=$!; sleep 1; kill -INT $P; wait $P; is "signals reach the program" "$? $(ls $W/out)" "5 caught"
fresh; echo in | box run -i --out $W/out $IMG sh -c 'cat >out/f'; is "input" "$(cat $W/out/f)" in
fresh; r --out $W/out $IMG sh -c '(exit 159)'; is "its own code 159" "$(g '[d["ended"],d["exit_code"]]')" "['finished', 159]"
fresh; r --out $W/out $PY python3 -c 'import os
for i in range(1010): open(f"out/{i}","w")
f=open("out/huge","wb"); f.truncate(10<<40)'; is "at most 1000 files, and no huge ones" "$(g '[len(d["files"]),len(d["warnings"])]') $(ls $W/out | wc -l) $(du -sm $W/out | cut -f1)" "[1000, 1] 1000 $(du -sm $W/out | cut -f1)"
# A hostile program can read the mark and send a list of its own.
cat >$W/code/evil.py <<'P'
import json,re,struct,sys,os,time
mark=re.search(rb'"Mark":"([0-9a-f]+)"',open("/proc/1/cmdline","rb").read()).group(1)
def h(n,s,d=b""): b=json.dumps({"Name":n,"Size":s}).encode(); return struct.pack(">I",len(b))+b+d
bad={"up":h("../escaped",1,b"x"),"root":h("/tmp/boxjson-escaped",1,b"x"),"inside":h("a/../../escaped",1,b"x"),"negative":h("n",-5),"big":h("n",1<<50),"length":b"\xff\xff\xff\xff","twice":h("t",1,b"1")+h("t",1,b"2"),"dir":h("d/x",1,b"1")+h("d",1,b"2"),"half":h("h",100,b"x"),"nul":h("a\0b",1,b"x")}[sys.argv[1]]
os.write(1,mark+bad); time.sleep(.2)
P
for k in up root inside negative big length twice dir half nul; do fresh; r --out $W/out --code $W/code $PY python3 evil.py $k; [ "$(g '[d["ended"],len(d["warnings"])]')" = "['finished', 1]" ] && [ ! -e $W/escaped ] && [ ! -e /tmp/boxjson-escaped ] && [ "$(find $W/out -type f -size +1 | wc -l)" = 0 ] && ok "a forged list: $k" || no "a forged list: $k" "$(cut -c1-400 $W/r); $(find $W/out)"; done
for a in "--json -d" "--json -t" "--work --container" "--out $W/out --snapshot"; do fresh; box run $a $IMG true >/dev/null 2>&1; is "refused: ${a//$W\//}" $? 2; done

echo "-- with ready sandboxes"
n(){ box ready | awk '/ ready for/{s+=$1}END{print s+0}'; }; full(){ for i in $(seq 100); do [ $(n) -ge $1 ] && return; sleep .1; done; }
box ready -n 2 --json --work --code $C $PY >/dev/null; full 2; is "are made" "$(n)" 2
fresh; r --out $W/out --code $C $PY sh -c 'test -e /.box-start && python3 app.py; echo f >out/f; exit 6'; is "same result" "$(g '[d["ended"],d["exit_code"],d["stdout"],d["stderr"],d["files"],d["run"]!="",d["peak_memory_mb"]>0]')" "['finished', 6, '5 /work\n', '', [{'name': 'f', 'bytes': 2}], True, True]"; is "and one was used" "$(n)" 1; full 2
r --work --time 1s --code $C $PY sh -c 'echo a; sleep 9'; is "timeout" "$(g '[d["ended"],d["stdout"],d["stderr"]]')" "['timeout', 'a\n', '']"; full 2
r --work --code $C $PY python3 -c 'print("x"*50000)'; is "long output" "$(g 'd["output_cut"]["stdout_bytes"]') $(box logs $(g 'd["run"]') | wc -c)" "50001 50001"; full 2
s=$(date +%s%N); r --work --code $C $PY true; echo "info  took $(( ($(date +%s%N)-s)/1000000 )) ms"; box ready --stop >/dev/null

echo "-- many at once"
for k in $(seq 20); do for i in $(seq 30); do (box run $IMG true >/dev/null 2>$W/m$k.$i || echo failed >>$W/m) & done; wait $(jobs -p | grep -v "^$F$"); done; is "600 starts, 30 at a time" "$(cat $W/m 2>/dev/null | wc -l) $(cat $W/m[0-9]* | sort -u | head -2)" "0 "
is "nothing left behind" "$(ls /run/box/runs /var/lib/box/launchers /run/netns | grep -v : | grep -c .) $(ls /var/lib/box/logs | grep -c new-)" "0 0"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
