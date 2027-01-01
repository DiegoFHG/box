#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Functions, the default kind of run: no server files, code from a copy. Needs root, gcc and box on the PATH, and fakedns.
cd "$(dirname "$0")"; IMG=alpine:3.22; PY=python:3.13-slim; W=$(mktemp -d /tmp/boxfn.XXXX); pass=0; fail=0; S=/var/lib/box
[ "$(box ready | cut -c1-10)" = "none ready" ] || { echo "there are ready sandboxes already; not touching them"; exit 2; }
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
is(){ [ "$2" = "$3" ] && ok "$1" || no "$1" "wanted '$3', got '$(echo "$2" | tail -3 | cut -c1-300)'"; }
want(){ case "$2" in *"$3"*) ok "$1";; *) no "$1" "wanted '$3', got '$(echo "$2" | tail -3 | cut -c1-300)'";; esac; }
gcc -O2 -o $W/break tools/break.c || exit 1; ${FAKEDNS:-/tmp/fakedns} >/dev/null 2>&1 & F=$!
mkdir $W/web; echo host-secret >$W/web/index.html; python3 -I -m http.server 8095 -d $W/web >/dev/null 2>&1 & H=$!
trap 'kill $F $H 2>/dev/null; box ready --stop >/dev/null; rm -rf $W' EXIT; HOSTIP=$(hostname -I | awk '{print $1}')
box run $IMG true || exit 1; box run $PY true || exit 1

echo "-- the image"
sums='find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /etc/hosts -o -path /etc/hostname -o -path /etc/resolv.conf -o -path "/.box*" -o -path /code -o -path /work \) -prune -o \( -type f -readable -exec md5sum {} + \) -o \( ! -type f -printf "%p %y %l %m %U %G\n" \) | grep -v "^/ d\|^/etc d" | sort | md5sum'
a=$(box run --time 60s $PY sh -c "$sums"); is "same files, links, owners and permissions as in a container" "$a" "$(box run --container --strict --time 60s $PY sh -c "$sums")"
for i in $S/packed/* $S/parts-*; do fsck.erofs $i >$W/o 2>&1 || no "fsck $i" "$(tail -1 $W/o)"; done; ok "a separate checker accepts the packed images"
truncate -s -4096 $S/packed/*; want "a damaged one is made again" "$(box run $IMG echo fine 2>&1; box run $PY echo fine 2>&1)" preparing
rm $S/packed/*; for i in 1 2 3 4; do box run $IMG echo fine >$W/p$i 2>&1 & done; wait $(jobs -p | grep -v "^$F$\|^$H$"); is "four first runs at once pack it once" "$(cat $W/p* | grep -c fine) $(cat $W/p* | grep -c preparing)" "4 1"
is "names, own address and host name" "$(box run $PY python3 -c 'import socket;print(socket.gethostbyname("localhost"),open("/etc/hostname").read().strip()==socket.gethostname())')" "127.0.0.1 True"

echo "-- the code"
C=$W/code; mkdir -p $C/lib $C/many; echo 'import lib.m, os; print(lib.m.x, os.getcwd(), os.getuid())' >$C/app.py; echo 'x = "hello"' >$C/lib/m.py; chmod 600 $C/app.py; chmod 700 $C/lib; ln -s $W/web/index.html $C/out; ln -s app.py $C/in; ln $C/app.py $C/twin; mkfifo $C/pipe; mknod $C/disk b 254 0; for i in $(seq 1500); do echo $i >$C/many/file-with-a-longer-name-$i; done; head -c 5000000 /dev/urandom >$C/big; : >$C/empty; printf '#!/bin/sh\necho ran' >$C/run; chmod 700 $C/run
is "it runs, whatever its permissions here" "$(box run --code $C $PY python3 app.py)" "hello /code 65534"
r=$(box run --code $C $PY sh -c 'cat out; cat in | wc -l; cmp app.py twin && echo same; ls | tr "\n" " "; ls many | wc -l; cat many/* | sort -n | tail -1; md5sum <big; wc -c <empty; ./run' 2>&1)
case "$r" in *host-secret*) no "links out of the folder lead nowhere" "$r";; *) ok "links out of the folder lead nowhere";; esac
is "every other file arrives" "$(echo "$r" | grep -v "^cat: out")" "1
same
app.py big empty in lib many out run twin 1500
1500
$(md5sum <$C/big)
0
ran"
r=$(box run --code $C $PY sh -c '(echo x >>app.py; echo x >new; rm app.py; chmod 777 lib) 2>/dev/null; true'; ls $C | wc -l; wc -l <$C/app.py); is "the program cannot change it" "$(echo $r)" "11 1"
(cd $W && is "a plain folder name works" "$(box run --code code $PY cat lib/m.py)" 'x = "hello"'; echo $pass $fail >$W/n); read pass fail <$W/n
n=$(ls $S/code | wc -l); box run --code $C $PY true; echo '# 2' >>$C/app.py; box run --code $C $PY true; is "the same code is kept once, changed code is new" "$(ls $S/code | wc -l)" $((n+1))
for x in "/" "/proc" "/var/lib/box" "$C/app.py" "$W/none" "$C/in"; do box run --code $x $PY true >/dev/null 2>&1; [ $? = 2 ] && ok "refused: --code ${x#$W/}" || no "refused: --code $x" accepted; done

echo "-- closed to the server"
box run --time 20s --net internet --code $C $PY sleep 9 & P=$!; sleep 1.5; p=$(pgrep -f runsc-sandbox | head -1)
is "gVisor itself is nobody on the server too" "$(awk '/^Uid|^Gid/{print $2,$3,$4,$5}/^Cap(Prm|Eff|Bnd)/{print $2+0}' /proc/$p/status | xargs)" "65534 65534 65534 65534 65534 65534 65534 65534 0 0 0"
is "Linux never saves its memory to disk" "$(for q in $(pgrep -P $(awk '{print $4}' /proc/$p/stat)) $(pgrep -P $p); do awk '/core file/{print $5,$6}' /proc/$q/limits; done | sort -u)" "1 1"
is "no process that opens files for it" "$(pgrep -fc runsc-gofer)" 0
ls -l /proc/$p/fd | grep -oE '> /.*' | grep -v '/dev/null\|memfd' | sort >$W/fds; [ $(wc -l <$W/fds) = 4 ] && [ $(grep -cE '/var/lib/box/(packed|code|parts)|/run/box/runs/[0-9a-f]+/files' $W/fds) = 4 ] && ok "gVisor holds only the four packed files" || no "open files" "$(cat $W/fds)"
kill $P; wait $P
r=$(box run $IMG sh -c 'id -u; grep CapEff /proc/self/status; for d in / /etc /code /.box /usr; do (echo x >$d/new) 2>/dev/null && echo wrote $d; done; echo x >/tmp/a && cat /tmp/a; mount -t tmpfs t /tmp 2>/dev/null && echo mounted; tail -n +3 /proc/net/dev | cut -d: -f1; grep -l "var/lib\|/run/box" /proc/self/mountinfo /proc/mounts'); is "nobody, no privileges, only /tmp, no network, no server paths" "$(echo $r)" "65534 CapEff: 0000000000000000 x lo"
cat >$W/code/net.py <<'P'
import socket,sys,threading
def t(a):
    h,p=a.rsplit(":",1)
    try: socket.create_connection((h,int(p)),3); print("open",a)
    except OSError: pass
for a in sys.argv[1:]: threading.Thread(target=t,args=(a,)).start()
P
L="1.1.1.1:80 good.test-site.com:80 169.254.169.254:80 $HOSTIP:8095 10.0.0.1:80 rebind.evil.com:80 meta.evil.com:80 db.corp.internal:80"
is "internet: public addresses only" "$(box run --net internet --dns 127.0.0.1:5399 --code $C $PY python3 net.py $L | sort | tr '\n' ' ')" "open 1.1.1.1:80 open good.test-site.com:80 "
is "a list: only what is on it" "$(box run --allow-net good.test-site.com:80 --dns 127.0.0.1:5399 --code $C $PY python3 net.py ${L/1.1.1.1:80/} good.test-site.com:443 9.9.9.9:80)" "open good.test-site.com:80"
is "off: nothing" "$(box run --code $C $PY python3 net.py $L)" ""
for a in "-p 80:80" "--join x" "-v $C:/x" "--disk 1g" "--strict=false"; do want "needs --container: $a" "$(box run $a $IMG true 2>&1)" "--container"; done

echo "-- limits and rules"
s=$(date +%s%N); box run $IMG sleep 40 2>/dev/null; is "10 seconds unless you say otherwise" "$? $(( ($(date +%s%N)-s)/500000000 ))" "124 20" # in half seconds
box run $PY python3 -c 'a=[]
while 1: a.append(bytearray(1<<20))' 2>$W/e; is "512 MB" "$? $(grep -o '512 MB' $W/e)" "137 512 MB"
box run $PY python3 -c 'f=open("/tmp/x","wb")
try:
    while 1: f.write(bytes(1<<20))
except OSError as e: print(f.tell()>>20<=256, e.errno)' >$W/o 2>&1; is "/tmp stops at 256 MB" "$(cat $W/o)" "True 28"
box run $PY python3 -c 'import ctypes,time; ctypes.CDLL(None).ptrace(0,0,0,0); time.sleep(2); print("SURVIVED")' >$W/o 2>&1; is "the ptrace rule" "$? $(grep -c SURVIVED $W/o)" "123 0"
want "--only-program allows its program" "$(box run --only-program /bin/busybox $IMG sh -c '(echo x >/n) 2>/dev/null; ls /n 2>/dev/null; echo fine' 2>&1)" fine
box run --only-program /bin/busybox $IMG sh -c 'cp /bin/busybox /tmp/x; /tmp/x true; sleep 2; echo SURVIVED' >$W/o 2>&1; is "and nothing else" "$? $(grep -c SURVIVED $W/o)" "123 0"
box run $IMG sh -c '(exit 159)'; is "a program may end with code 159 itself" $? 159; box run $PY python3 -c 'import os,threading as t; t.Thread(target=int).start(); os.kill(os.getpid(),31)'; is "or by that signal" $? 159
for c in 59:execve 41:socket 257:openat 165:mount; do box run $IMG sleep 9 2>$W/e & P=$!; sleep .8; p=$(pgrep -f runsc-sandbox | head -1); for t in $(ls /proc/$p/task); do $W/break $t ${c%:*} >$W/b; [ $? = 0 ] && break; done; wait $P; r="$? $(grep -c 'rule gvisor' $W/e)"; is "gVisor itself asks for ${c#*:}: killed and reported" "$r" "123 1"; done

echo "-- ready"
box ready -n 2 --code $C $PY >/dev/null; s=$(date +%s%N); r=$(box run --code $C $PY python3 app.py); e=$(( ($(date +%s%N)-s)/1000000 )); is "a ready function" "$r" "hello /code 65534"; echo "info  took $e ms"
sleep 1; n(){ box ready | awk '/ ready for/{s+=$1}END{print s+0}'; }; is "is replaced" "$(n)" 2
echo '# 3' >>$C/app.py; box run --code $C $PY true; is "changed code does not use the old ones" "$(n)" 2
box ready --stop >/dev/null
m(){ free -k | awk '/^Mem/{print $7}'; }; for i in $(seq 9); do box run --time 0 $IMG sleep 77 & Q="$Q $!"; done; sleep 3; a=$(m); kill $Q; wait $Q 2>/dev/null; sleep 1; echo "info  memory of each idle function: $(( ($(m)-a)/9/1024 )) MB"
is "nothing left behind" "$(ls /run/box/runs /var/lib/box/launchers /run/netns | grep -v : | grep -c .)$(iptables -S | grep -c BOX)" 00
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
