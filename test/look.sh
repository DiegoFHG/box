cd "$(dirname "$0")"; IMG=alpine:3.22
uname -r; cat /proc/sys/kernel/core_pattern; ulimit -c; stat -fc %T /sys/fs/cgroup; cat /proc/sys/kernel/yama/ptrace_scope
gcc -O2 -o /tmp/break tools/break.c; box run $IMG true
one(){ echo "=== $1"; dmesg -C; box run $IMG sleep 9 & P=$!; sleep .8; p=$(pgrep -f runsc-sandbox | head -1); ps -eo pid,ppid,stat,args | grep -v ' \[' | grep -i 'runsc\|box' | cut -c1-120
T=/sys/kernel/tracing; echo > $T/trace; echo "sig==9||sig==31" >$T/events/signal/signal_generate/filter; echo 1 >$T/events/signal/signal_generate/enable; echo 1 >$T/events/sched/sched_process_exit/enable
for t in $(ls /proc/$p/task); do /tmp/break $t 59; r=$?; echo "break $r"; [ $r = 0 ] && break; done; wait $P; echo "box: $?"; dmesg | tail -5; grep -v '^#' $T/trace | grep -v 'comm=\(sleep\|ps\|grep\|ls\|dmesg\)' | tail -40; echo 0 >$T/events/signal/signal_generate/enable; echo 0 >$T/events/sched/sched_process_exit/enable; }
one plain 01
echo core > /proc/sys/kernel/core_pattern; one "no core program" 01
ulimit -c 0
for i in $(seq 12); do for a in "1.1.1.1" "one.one.one.one"; do printf '%s ' "$(curl -s -o /dev/null -m 3 -w '%{http_code}/%{time_total}' http://$a/)"; done; done; echo
for i in 1 2 3 4 5 6; do (time box run --container --net internet $IMG wget -qO- -T5 http://1.1.1.1/) 2>&1 | grep 'wget\|real' | tr '\n' ' '; done
