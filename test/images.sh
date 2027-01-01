#!/bin/bash
[ -n "$BASH_VERSION" ] || exec bash "$0" "$@" # in other shells, the waits below never end
# Runs six popular images at once: ./images.sh "" for functions, --container, or "--container --strict".
one(){ p=$1; n=$2; shift 2; o=$(timeout 100 box run $p "$@" 2>&1); c=$?; case "$o" in *WORKS*) r=works;; *) r=fails;; esac
 printf '%-10s %-9s %s%s\n' "$n" "${p:-function}" $r "$([ $r = fails ] && echo "  exit $c: $(echo "$o" | grep -v '^$' | tail -1 | cut -c1-150)")"; }
# As containers, nginx comes from its image without root, and PostgreSQL gets its own user.
suite(){ p=$1; t="--time 60s"; ng=nginx:alpine; port=80; pg=
[ "$p" = --container ] && pg="--user postgres"; case "$p" in --container*) ng=nginxinc/nginx-unprivileged:alpine port=8080;; esac
one "$p" nginx $t -e P=$port $ng sh -c 'nginx & sleep 2; wget -qO- http://127.0.0.1:$P/ | grep -q Welcome && echo WORKS' &
one "$p" redis $t redis:alpine sh -c 'redis-server --save "" >/dev/null & sleep 1; redis-cli set a 1; [ "$(redis-cli get a)" = 1 ] && echo WORKS' &
one "$p" postgres $t $pg -e POSTGRES_PASSWORD=x postgres:17-alpine sh -c 'docker-entrypoint.sh postgres & for i in $(seq 40); do sleep 1; psql -h 127.0.0.1 -U postgres -c "select 41+1" 2>/dev/null | grep -q 42 && echo WORKS && exit; done; exit 1' &
one "$p" python $t python:3.13-alpine python3 -c 'import sqlite3,ssl,subprocess;c=sqlite3.connect("/tmp/a");c.execute("create table t(a)");print(subprocess.check_output(["echo","WORKS"]).decode())' &
one "$p" node $t node:22-alpine node -e 'require("http").createServer((q,r)=>r.end("WORKS")).listen(8080,()=>fetch("http://127.0.0.1:8080").then(r=>r.text()).then(t=>{console.log(t);process.exit()}))' &
one "$p" "go build" $t -e HOME=/tmp -e GOCACHE=/tmp/c golang:1.25-alpine sh -c 'mkdir /tmp/m && cd /tmp/m && printf "package main\nfunc main(){println(\"WORKS\")}" > main.go && go mod init m 2>/dev/null; go build -o /tmp/m/x . && /tmp/m/x' &
wait; }
r=$(suite "$1"); echo "$r"; case "$r" in *" fails "*) exit 1;; esac
