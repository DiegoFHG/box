#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Networks between sandboxes: members reach each other, nobody else does. Needs root and box on the PATH.
cd "$(dirname "$0")"; PG=postgres:17-alpine; PY=python:3.13-alpine; W=$(mktemp -d); N=j$$; pass=0; fail=0
trap 'box stop $(box ps | awk "\$2 ~ /^$N/{print \$2}") >/dev/null 2>&1; kill $H 2>/dev/null; rm -rf $W' EXIT
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
want(){ case "$2" in *"$3"*) ok "$1";; *) no "$1" "wanted '$3', got: $(echo "$2"|tail -3|cut -c1-300)";; esac; }
never(){ case "$2" in *"$3"*) no "$1" "found '$3'";; *) ok "$1";; esac; }
HOSTIP=$(hostname -I | awk '{print $1}'); echo x >$W/f; python3 -I -m http.server 8097 -d $W >/dev/null 2>&1 & H=$!
# try HOST:PORT... prints open, or closed, for each; a refusal still means that packets got through
cat >$W/try.py <<'P'
import socket,sys,threading
def t(a):
    h,p=a.rsplit(":",1)
    try: socket.create_connection((h,int(p)),2); r="open"
    except ConnectionRefusedError: r="open"
    except OSError: r="closed"
    print(f"{a}={r}",flush=True)
for a in sys.argv[1:]: threading.Thread(target=t,args=(a,)).start()
P
try(){ f=$1; shift; box run --container -v $W/try.py:/try.py $f $PY python3 /try.py "$@" 2>&1; }
serve='import socket,threading
def tcp():
    s=socket.create_server(("",7000),backlog=99)
    while True: c,_=s.accept(); c.sendall(b"tcp-answer"); c.close()
threading.Thread(target=tcp).start()
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(("",7001)); print("ready",flush=True)
while True: d,a=u.recvfrom(999); u.sendto(b"udp-"+d,a)'
srv(){ n=$1; shift; box run --container -d --name $N-$n "$@" $PY python3 -c "$serve" >/dev/null || no "start $n" ""; }
ready(){ for i in $(seq 80); do box logs $1 2>/dev/null | grep -q "$2" && return; sleep .1; done; }
addr(){ iptables -S | sed -n "s/^-A BOX-$(box ps | awk "\$2==\"$1\"{print \$1}") ! -s \([0-9.]*\)\/32.*/\1/p"; }
box run --container $PY true; box run --container alpine:3.22 true

echo "-- an app and its database"
box run --container --user postgres -d --name $N-db --join $N-app -e POSTGRES_PASSWORD=pw $PG >/dev/null & srv a --join $N-app & srv other --join $N-else & srv alone --net internet & srv strict --strict --time 60s --join $N-app & wait $(jobs -p | grep -v "^$H$")
ready $N-db "listening on IPv4"; for n in a other alone strict; do ready $N-$n ready; done
r=$(box run --container --join $N-app -e PGPASSWORD=pw -e PGCONNECT_TIMEOUT=3 $PG sh -c "for i in 1 2 3 4 5 6 7 8 9 10; do psql -h $N-db -U postgres -tc 'select 41+1' && break; sleep .5; done" 2>&1); want "PostgreSQL answers by name" "$r" 42
want "the history shows who was called" "$(box trace)" "$N-db: joined sandbox at"
r=$(box run --container --join $N-app $PY python3 -c "import socket
print(socket.create_connection(('$N-a',7000),3).recv(99)); u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.settimeout(3); u.sendto(b'hi',('$N-a',7001)); print(u.recv(99)); print(socket.create_connection(('$N-strict',7000),3).recv(99))"); want "TCP between members" "$r" tcp-answer; want "UDP between members" "$r" udp-hi; [ $(echo "$r" | grep -c tcp-answer) = 2 ] && ok "a strict sandbox can join" || no strict "$r"

echo "-- nobody else"
A=$(addr $N-a); O=$(addr $N-other); L=$(addr $N-alone); [ -n "$A" ] && [ -n "$O" ] && [ -n "$L" ] || no "addresses" "$A $O $L"
r=$(try "--join $N-app" $A:7000 $O:7000 $L:7000 $N-other:7000 $N-alone:7000 $HOSTIP:8097 169.254.169.254:80 1.1.1.1:80 10.0.0.1:80); want "control: a member is reachable by address" "$r" "$A:7000=open"; [ $(echo "$r" | grep -c =open) = 1 ] && ok "a member with the network off reaches nothing else" || no "member" "$r"
r=$(try "--net internet" $A:7000 $O:7000 $N-a:7000 1.1.1.1:80); want "control: internet works" "$r" "1.1.1.1:80=open"; [ $(echo "$r" | grep -c =open) = 1 ] && ok "a sandbox that did not join reaches no member" || no "outsider" "$r"
r=$(try "--join $N-app --net internet" $A:7000 $N-a:7000 $O:7000 1.1.1.1:80 169.254.169.254:80 $HOSTIP:8097); [ $(echo "$r" | grep -c =open) = 3 ] && ok "internet and members together, still not the server or metadata" || no "both" "$r"
r=$(try "--join $N-app --join $N-else" $A:7000 $N-other:7000 $L:7000); [ $(echo "$r" | grep -c =open) = 2 ] && ok "two networks at once" || no "two networks" "$r"
r=$(try "--join $N-app --allow-net 1.1.1.1:80" $N-a:7000 1.1.1.1:80 9.9.9.9:80); [ $(echo "$r" | grep -c =open) = 2 ] && ok "with a destination list" || no "list" "$r"
G=$(echo $A | awk -F. '{print $1"."$2"."$3"."$4-1}'); r=$(try "--join $N-app" $G:7000 $G:53 $G:8097); never "not the server behind a member's link" "$r" =open
want "ps shows it" "$(box ps)" "off +$N-app"

echo "-- coming and going"
box stop $N-a >/dev/null; r=$(try "--join $N-app" $N-a:7000 $A:7000); never "gone after stop" "$r" =open
box run --container -d --name $N-late --join $N-app $PY python3 -c "import socket,time
while True:
    try: print(socket.create_connection(('$N-a',7000),2).recv(99),flush=True); break
    except OSError: time.sleep(.2)" >/dev/null
srv a --join $N-app; ready $N-late tcp-answer; want "a later member is found by an earlier one" "$(box logs $N-late)" tcp-answer; [ "$(addr $N-a)" = "$A" ] && ok "and has its old address" || no "address" "$A $(addr $N-a)"
I=$(box ps | awk "\$2==\"$N-a\"{print \$1}"); kill -9 $(cut -d' ' -f1 /run/box/runs/$I/owner); sleep .3; r=$(try "--join $N-app" $N-a:7000 2>&1); never "gone when box is killed" "$r" =open; [ $(iptables -S | grep -c $I) = 0 ] && ok "and its rules with it" || no "rules" "$(iptables -S | grep $I)"
for i in $(seq 12); do box run --container --name $N-m$i --join $N-app alpine:3.22 sleep 1 >>$W/err 2>&1 || echo "exit $?" >>$W/err & done; wait $(jobs -p | grep -v "^$H$"); [ -s $W/err ] && no "12 at once" "$(head -3 $W/err)" || ok "12 joining and leaving at once"
box stop $N-db $N-other $N-alone $N-strict >/dev/null 2>&1; sleep .3; r="$(iptables -S; iptables -t nat -S)"; [ -z "$(box ps | tail -n +2)" ] && [ $(echo "$r" | grep -ci box) = 0 ] && ok "nothing left behind" || no "left behind" "$(echo "$r" | grep -i box | head -3)"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
