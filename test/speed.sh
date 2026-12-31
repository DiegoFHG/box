#!/bin/bash
# Is --kvm faster on this server? Runs the same work with and without it, in turns: ./speed.sh [ROUNDS], 5 by default, about a minute.
# Needs root and box on the PATH. Leave the server otherwise idle.
cd "$(dirname "$0")"; IMG=python:3.13-slim; N=${1:-5}; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
box check | grep -q '^ok *KVM' || { box check | grep KVM; echo "Without KVM there is nothing to compare."; exit 2; }
grep -qw hypervisor /proc/cpuinfo && echo "This server is itself a virtual machine, where --kvm is often slower." || echo "This is a physical server."
echo "$(sed -n 's/^model name.*: //p' /proc/cpuinfo | head -1), $(nproc) processors, Linux $(uname -r)"
one(){ box run $1 --cpus 2 --time 5m --allow launch-rate --code tools $IMG python3 speed.py >>$W/$2 || { echo "failed: box run $1"; exit 1; }
 for i in 1 2 3 4 5; do s=$(date +%s%N); box run $1 $IMG true || exit 1; echo "short_run $(( ($(date +%s%N)-s)/1000 ))e-3" >>$W/$2; done; }
box run $IMG true || exit 1; box run --kvm $IMG true || exit 1
for r in $(seq $N); do one --kvm=false normal; one --kvm kvm; done
middle(){ awk -v n=$2 '$1==n{print $2+0}' $W/$1 | sort -g | awk '{a[NR]=$1}END{print a[int((NR+1)/2)]}'; }
printf '\n%-34s %10s %10s   %s\n' "Milliseconds, middle value" normal --kvm "with --kvm"
while read n text; do a=$(middle normal $n); b=$(middle kvm $n)
 awk -v t="$text" -v a=$a -v b=$b 'BEGIN{r=a/b; printf "%-34s %10.0f %10.0f   %s\n", t, a, b, (r>1.15 ? sprintf("%.1fx faster",r) : (r<.87 ? sprintf("%.1fx slower",1/r) : "about the same"))}'
done <<T
short_run a whole run that does nothing
calculation calculation
system_calls 300,000 small system calls
small_files 3,000 small files
messages 10,000 messages between processes
programs starting 50 programs
imports Python with many imports, 3 times
database 1,000 SQLite transactions
T
echo "Differences below 15% are called the same, because the same work varies by up to 10% between runs."
