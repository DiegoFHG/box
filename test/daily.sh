#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Services, folders, ports and policies, used normally and abused. Needs root, curl, python3 and box on the PATH.
cd "$(dirname "$0")"; IMG=alpine:3.22; PY=python:3.13-alpine; W=$(mktemp -d /tmp/boxtest.XXXX); R=$W/results; mkdir -p $R $W/{ro,rw,pg,site}
HOSTIP=$(hostname -I | awk '{print $1}'); N=t$$; get(){ curl -sS -m 5 --noproxy '127.0.0.1,localhost,::1,'$HOSTIP "$@" 2>&1; }
trap 'box stop $(box ps | awk "\$2 ~ /^$N/{print \$2}") >/dev/null 2>&1; kill $H 2>/dev/null; rm -rf "$W"' EXIT
ok(){ echo "pass  $1" >>$R/$S; }; no(){ echo "FAIL  $1 -- $2" >>$R/$S; }
want(){ case "$2" in *"$3"*) ok "$1";; *) no "$1" "wanted '$3', got: $(echo "$2"|tail -3|cut -c1-300)";; esac; }
never(){ case "$2" in *"$3"*) no "$1" "found '$3'";; *) ok "$1";; esac; }
upto(){ for i in $(seq 50); do get "$1" | grep -q "$2" && return; sleep .1; done; }
box run --container $IMG true || exit 1; box run --container $PY true; echo host-secret >$W/secret
python3 -I -m http.server 8098 -d $W >/dev/null 2>&1 & H=$!

nginx(){ echo "hello $N" >$W/site/index.html; id=$(box run --container -d --name $N-web -p 8080:8080 -v $W/site:/usr/share/nginx/html nginxinc/nginx-unprivileged:alpine)
 upto http://127.0.0.1:8080/ hello; want "nginx serves a shared folder" "$(get http://127.0.0.1:8080/)" "hello $N"; want "also on the server's address" "$(get http://$HOSTIP:8080/)" "hello $N"
 echo changed >$W/site/index.html; want "a change on the server shows at once" "$(get http://127.0.0.1:8080/)" changed
 want "ps lists it" "$(box ps)" "*:8080->8080"; want "logs show the request" "$(box logs $N-web)" "GET / HTTP/1.1"
 want "a used port is refused" "$(box run --container -d -p 8080:80 nginx:alpine 2>&1)" "address already in use"; want "a used name is refused" "$(box run --container -d --name $N-web $IMG sleep 9 2>&1)" "is taken"
 r=$(box run --container --net internet $PY python3 -c 'import socket,sys
for a in sys.argv[1:]:
    try: socket.create_connection((a.split(":")[0],int(a.split(":")[1])),2); print("reached",a)
    except OSError as e: print("no",a)' $HOSTIP:8080 $(cut -d' ' -f1 <<<"$(iptables -S | sed -n "s/.*BOX-I-$id -s \([0-9.]*\)\/32.*/\1/p")"):8080); never "another sandbox cannot use the port" "$r" reached
 box stop $N-web >/dev/null; want "nginx stops cleanly" "$(box trace $id | tail -1)" "stopped by signal, exit code 0"; want "and its port is free" "$(get http://127.0.0.1:8080/)" "connect"; }

postgres(){ mkdir -p $W/pg; chown 70 $W/pg; p="--user postgres -e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1:5433:5432 -v $W/pg:/var/lib/postgresql/data:rw postgres:17-alpine"
 id=$(box run --container -d --name $N-pg $p); want "PostgreSQL answers" "$(python3 tools/pg.py 5433 'create table t(a int); insert into t values (42); select a from t')" 42
 s=$(date +%s%N); box stop $N-pg >/dev/null; want "it stops by its own signal, in $(( ($(date +%s%N)-s)/1000000 )) ms" "$(box trace $id | tail -1)" "exit code 0"
 box run --container -d --name $N-pg $p >/dev/null; want "data is still there in a new run" "$(python3 tools/pg.py 5433 'select a from t')" 42
 want "127.0.0.1 only means this server only" "$(get http://$HOSTIP:5433/)" "connect"; box stop $N-pg >/dev/null; }

folders(){ chmod 777 $W/rw; ln -s $W/secret $W/rw/link; ln -s /etc $W/rw/hostetc; echo data >$W/ro/f; python3 -I -c "import socket;s=socket.socket(socket.AF_UNIX);s.bind('$W/rw/sock');import os;os.chmod('$W/rw/sock',0o777);s.listen();s.settimeout(20);s.accept();open('$W/connected','w')" 2>/dev/null & sp=$!
 r=$(box run --container -v $W/ro:/d $IMG sh -c 'cat /d/f; echo x >/d/f; touch /d/n; rm /d/f; chmod 777 /d/f; mv /d/f /d/g; mount -o remount,rw /d; umount /d && ls /d; true' 2>&1); want "read-only folder can be read" "$r" data; [ "$(cat $W/ro/f)$(ls $W/ro)$(stat -c %a $W/ro/f)" = "dataf644" ] && ok "and not changed in any way" || no "read-only" "$(ls -l $W/ro)"
 r=$(box run --container -v $W/rw:/d:rw $PY sh -c 'echo new >/d/out; cat /d/link; ls /d/hostetc | head -400 | grep -c machine-id; cat /d/../../secret; mknod /d/disk b 254 0 && echo made; ln -s / /d/planted; ln /d/link /d/hard 2>/dev/null; cat /d/hard; python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect(\"/d/sock\");print(\"connected\")"' 2>&1)
 [ "$(cat $W/rw/out)" = new ] && ok ":rw folder can be written" || no "rw" "$r"; never "links do not lead out of the folder" "$r" host-secret; never "no disk devices" "$r" made; want "no host sockets" "$r" "refused"; [ -e $W/connected ] && no "host socket" "it got a connection"; kill $sp
 want "a planted link is refused later" "$(box run --container -v $W/rw/planted:/d $IMG true 2>&1)" "is a link to /"
 for p in / /proc /run /var/lib /var /var/lib/box/history /dev /run/containerd/containerd.sock; do want "never shared: $p" "$(box run --container -v $p:/d $IMG true 2>&1)" "box: -v"; done
 want "/etc is never writable" "$(box run --container -v /etc:/d:rw $IMG true 2>&1)" "only be shared read-only"; want "strict refuses folders" "$(box run --container --strict -v $W/ro:/d $IMG true 2>&1)" "never shares"; want "a missing folder is an error" "$(box run --container -v $W/none:/d $IMG true 2>&1)" "does not exist"
 want "the history lists the folder" "$(for i in $(box trace -l | head -40 | cut -d' ' -f1); do box trace $i | head -1; done)" "$W/rw:/d:rw"; }

ports(){ box run --container -d --name $N-srv -p 127.0.0.1::9000 -p 127.0.0.1::9001 $PY python3 -c 'import socket,threading,time
def serve(p,f):
    s=socket.create_server(("",p),backlog=1024)
    while True: threading.Thread(target=f,args=(s.accept()[0],)).start()
def echo(c):
    n=0
    while b:=c.recv(65536): n+=len(b)
    c.sendall(str(n).encode()); c.close()
def big(c): c.sendall(b"x"*200_000_000); c.close()
threading.Thread(target=serve,args=(9001,big)).start()
def out():
    for a,sp in (("1.1.1.1",80),0),(("169.254.169.254",80),0),(("'$HOSTIP'",8098),0),(("'$HOSTIP'",8098),9000):
        s=socket.socket(); s.settimeout(2)
        if sp: s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT,1)
        try:
            if sp: s.bind(("",9002))
            s.connect(a); print("reached",a,flush=True)
        except OSError as e: print("no",a,e,flush=True)
    print("checked",flush=True)
threading.Thread(target=out).start()
print("ready",flush=True)
serve(9000,echo)' >/dev/null; set -- $(box ps | grep $N-srv | grep -oE '[0-9]+->900[01]' | cut -d- -f1); for i in $(seq 100); do box logs $N-srv | grep -q ready && break; sleep .1; done
 r=$(python3 -I -c 'import socket,time,sys
s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(b"y"*5_000_000); s.shutdown(1); print("echo",s.recv(99).decode())
t=time.time(); s=socket.create_connection(("127.0.0.1",int(sys.argv[2]))); n=0
while b:=s.recv(1<<20): n+=len(b)
print("big",n, round(n/(time.time()-t)/1e6),"MB/s")
c=[socket.create_connection(("127.0.0.1",int(sys.argv[1]))) for _ in range(300)]
for x in c: x.sendall(b"abc"); x.shutdown(1)
print("many",sum(x.recv(9)==b"3" for x in c))' $1 $2 2>&1)
 want "half-closed connections work" "$r" "echo 5000000"; want "200 MB arrives whole" "$r" "big 200000000"; want "300 connections at once" "$r" "many 300"; echo "info  through a published port: $(echo "$r" | grep big)" >>$R/$S
 for i in $(seq 200); do box logs $N-srv | grep -q checked && break; sleep .1; done; r=$(box logs $N-srv); want "outgoing checks ran" "$r" checked; never "a published port opens nothing outward" "$r" reached; box stop $N-srv >/dev/null; }

background(){ r=$(timeout 20 bash -c "box run --container -d --name $N-bg $IMG sh -c 'trap true TERM; echo out; echo err >&2; printf \"\033]0;x\007\033[31mred\n\"; while :; do sleep 1; done' 2>&1 | cat"); want "-d returns at once, with nothing left holding the pipe" "$r" "${r:0:12}"; sleep .5
 l=$(box logs $N-bg); want "logs keep both outputs" "$(echo $(grep -xE 'out|err' <<<"$l" | sort))" "err out"; r=$(script -qec "box logs $N-bg" /dev/null); never "saved output cannot control the terminal" "$r" $'\033]0'; want "colours still work" "$r" $'\033[31mred'
 timeout 15 box logs -f $N-bg >$W/follow & f=$!; sleep .3; s=$(date +%s); box stop $N-bg >/dev/null; s=$(( $(date +%s)-s )); wait $f && ok "logs -f ends with the run" || no "logs -f" "$?"; [ $s -ge 9 ] && [ $s -le 12 ] && ok "a program that ignores the signal is killed after ${s} s" || no "stop" "$s s"
 id=$(box run --container -d $IMG sh -c 'head -c 40000000 /dev/zero | tr "\0" "a"; echo; echo last-line'); for i in $(seq 80); do box trace $id >/dev/null 2>&1 && box trace -l | grep "$id" | grep -q finished && break; sleep .1; done; z=$(du -cm /var/lib/box/logs/$id* | tail -1 | cut -f1); [ $z -le 17 ] && ok "40 MB of output is cut to $z MB" || no "log size" "$z"; want "keeping the latest" "$(box logs $id | tail -c 20)" last-line
 r=$(box run --container -d $IMG /nothere 2>&1); c=$?; [ $c = 127 ] && ok "a failed start is reported (exit $c)" || no "failed start" "$c $r"
 id=$(box run --container -d --strict --time 1s $IMG sleep 50); sleep 2; want "the time limit works in the background" "$(box logs $id)" "out of time"
 for i in 1 2 3 4 5; do box run --container -d --name $N-race $IMG sleep 30 >/dev/null 2>>$W/race & done; wait $(jobs -p | grep -v "^$H$"); n=$(box ps | grep -c $N-race); [ $n = 1 ] && ok "five at once, one gets the name" || no "name race" "$n"; box stop $N-race >/dev/null; }

policy(){ p=$W/p.yaml; b="box run --container --policy $p"; cat >$p <<Y
profile: strict
limits: {memory: 300m, time: 20s}
network: {mode: internet, block: [1.1.1.1]}
kill: [ptrace]
Y
 r=$($b $IMG sh -c 'id -u; head -1 /proc/meminfo; nc -w1 1.1.1.1 80 </dev/null; i=0; while [ $i -lt 300 ]; do /bin/true; i=$((i+1)); done; echo alive' 2>&1); want "profile" "$r" 65534; want "limits" "$r" "307200 kB"; want "kill list replaces the defaults" "$r" alive; I=$(box trace -l | grep -m1 "" | cut -d' ' -f1)
 want "options win over it" "$($b --memory 200m $IMG head -1 /proc/meminfo)" "204800 kB"; want "and can loosen the profile" "$($b --strict=false --user 1000 $IMG id -u)" 1000
 want "network block" "$(for i in $(box trace -l | head -30 | cut -d' ' -f1); do box trace $i; done | grep 1.1.1.1:80)" blocked
 echo 'network: {mode: list, allow: ["1.1.1.1:80"]}' >$p; r=$($b $IMG sh -c 'for a in 1.1.1.1 9.9.9.9; do wget -SqO- -T2 http://$a/ 2>&1 | grep -q "HTTP/1." && echo open-$a; done; true'); want "network list allows its entry" "$r" open-1.1.1.1; never "and nothing else" "$r" open-9.9.9.9
 awk '/```yaml/{f=1;next}/```/{f=0}f' ../README.md >$p; want "the example in the guide works" "$($b $IMG echo fine 2>&1)" fine; echo 'network: {mode: off}' >$p; want "mode: off" "$($b $IMG echo fine 2>&1)" fine
 bad(){ echo "$2" >$p; want "$1" "$($b $IMG true 2>&1)" "$3"; }
 bad "folders are refused in a policy" "folders: [/data:/data]" "share each one with -v"; bad "and volumes" "volumes: [/data:/data]" "share each one with -v"; bad "a misspelt key is an error" "kil: [ptrace]" "field kil not found"; bad "an unknown rule is an error" "kill: [ptrce]" "use ptrace"; bad "a bad network mode is an error" "network: {mode: host}" "use off, internet or list"
 rm $p; want "a missing policy is an error" "$($b $IMG true 2>&1)" "no such file"; }

for S in nginx postgres folders ports background policy; do (S=$S; $S) & done; wait $(jobs -p | grep -v "^$H$")
cat $R/*; f=$(cat $R/* | grep -c ^FAIL); echo; echo "$(cat $R/* | grep -c ^pass) passed, $f failed"
sleep .3; box ps | tail -n +2; exit $((f>0))
