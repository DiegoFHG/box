#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# box's memory library must not break or bloat programs in Alpine images. Needs root and box on the PATH.
cd "$(dirname "$0")"; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; pass=0; fail=0
ok(){ pass=$((pass+1)); echo "pass  $1"; }; no(){ fail=$((fail+1)); echo "FAIL  $1 -- $2"; }
t(){ n=$1; shift; ( o=$("$@" 2>&1); case "$o" in *"$W0"*) echo ok;; *) echo "$o" | tail -3;; esac >"$W/$n" ) & N="$N $n"; }; W0=FINE
box run --container -i --cpus 4 --memory 3g rust:1-alpine sh -c 'cat >/tmp/s.c; gcc -w -O1 -pthread -o /tmp/s /tmp/s.c && ldd /tmp/s | grep -q box-memory && /tmp/s && /tmp/s' <tools/stress.c >"$W/o" 2>&1; [ "$(grep -c 'stress ok' $W/o)" = 2 ] && ok "threads, copies of the program and every kind of request" || no stress "$(tail -3 $W/o)"
t python box run --container python:3.13-alpine python3 -c '
import threading,subprocess,sys,json,multiprocessing as m
def f(): assert json.loads(json.dumps(list(range(50000))))[-1]==49999
T=[threading.Thread(target=f) for _ in range(8)];[x.start() for x in T];[x.join() for x in T]
with m.get_context("fork").Pool(4) as p: assert sum(p.map(abs,range(1000)))==499500
b=bytearray()
for i in range(3000): b+=b"x"*50000
assert len(b)==150000000; print("FINE")'
t node box run --container node:22-alpine node -e 'const {Worker}=require("worker_threads");let n=0;for(let i=0;i<4;i++)new Worker("let a=[];for(let i=0;i<3e5;i++)a.push({i,s:\"x\"+i});require(\"worker_threads\").parentPort.postMessage(a.length)",{eval:true}).on("message",m=>{n+=m;if(n==1200000)console.log("FINE")})'
t npm box run --container node:22-alpine sh -c 'cd /tmp && npm init -y >/dev/null && npm pack --silent && tar -tzf tmp-1.0.0.tgz | grep -q package.json && echo FINE'
t ruby box run --container ruby:3-alpine ruby -e 'a=8.times.map{|k|Thread.new{(1..100000).map{|i|"v#{i*k}"}.size}}.sum(&:value); GC.start; puts "FINE" if a==800000 && `echo hi`=="hi\n"'
t php box run --container php:8-cli-alpine php -d memory_limit=600M -r '$a=[];for($i=0;$i<500000;$i++)$a["k$i"]=str_repeat("x",$i%40);ksort($a);echo count(json_decode(json_encode($a),true))==500000?"FINE":"bad";'
t java box run --container --memory 2g eclipse-temurin:21-jdk-alpine sh -c 'cd /tmp; echo "class A{public static void main(String[] x){var m=new java.util.HashMap<Integer,String>();for(int i=0;i<500000;i++)m.put(i,\"v\"+i);System.out.println(m.size()==500000?\"FINE\":\"bad\");}}" >A.java; java A.java'
t rust box run --container --memory 3g rust:1-alpine sh -c 'cd /tmp && cargo new -q a && cd a && cargo build -q && ./target/debug/a | grep -q Hello && echo FINE'
t redis box run --container redis:7-alpine sh -c 'redis-server --save "" >/dev/null & sleep 1; redis-benchmark -q -n 20000 -t set,get,lpush >/dev/null; redis-cli debug sleep 0 >/dev/null; [ "$(redis-cli dbsize | tr -dc 0-9)" -ge 1 ] && echo FINE'
t postgres box run --container --user postgres -e POSTGRES_PASSWORD=x postgres:17-alpine sh -c 'docker-entrypoint.sh postgres >/tmp/l 2>&1 & for i in $(seq 60); do sleep .5; grep -q "init process complete" /tmp/l && psql -h 127.0.0.1 -U postgres -Atc "select count(distinct md5(g::text)) from generate_series(1,200000) g" 2>/dev/null | grep -q 200000 && echo FINE && exit; done; tail -3 /tmp/l'
t nginx box run --container nginxinc/nginx-unprivileged:alpine sh -c 'nginx; for i in $(seq 200); do wget -qO /dev/null http://127.0.0.1:8080/ || exit; done; echo FINE'
wait; for n in $N; do [ "$(cat $W/$n)" = ok ] && ok $n || no $n "$(cat $W/$n)"; done
[ "$(box run --container python:3.13-slim env | grep -c PRELOAD)$(box run --container --image-memory alpine:3.22 env | grep -c PRELOAD)" = 00 ] && ok "left out of other images, and with --image-memory" || no "left out" ""
[ "$(box run --container -e LD_PRELOAD=/mine alpine:3.22 env 2>/dev/null | grep PRELOAD)" = LD_PRELOAD=/mine ] && ok "your own LD_PRELOAD wins" || no "own" ""
box run --container --memory 100m python:3.13-alpine python3 -c 'a=[]
while 1: a.append(bytearray(1<<20))' >"$W/o" 2>&1; [ $? = 137 ] && ok "the memory limit still holds" || no "limit" "$(tail -2 $W/o)"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
