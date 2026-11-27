#!/usr/bin/env bash
# Measures a running process for NFR-003 (average CPU) and NFR-004 (peak memory).
#
# Usage: scripts/measure-process.sh <pid> <seconds>
#
# CPU: (utime + stime) from /proc/<pid>/stat at start and end, divided by the elapsed
# time, as a percentage of one core. Memory: VmHWM (peak resident set) from
# /proc/<pid>/status at the end. Reads /proc only; needs no privileges for own processes.
set -euo pipefail
export LC_ALL=C

if [ $# -ne 2 ] || ! [[ "$1" =~ ^[0-9]+$ ]] || ! [[ "$2" =~ ^[1-9][0-9]*$ ]]; then
    echo "usage: $0 <pid> <seconds>" >&2
    exit 2
fi
pid=$1
seconds=$2
hz=$(getconf CLK_TCK)

cpu_ticks() {
    # Fields 14 and 15 (utime, stime), counted after the last ')' of the name.
    sed 's/.*) //' "/proc/$pid/stat" | awk '{ print $12 + $13 }'
}
uptime_s() { awk '{ print $1 }' /proc/uptime; }

[ -r "/proc/$pid/stat" ] || { echo "no such process: $pid" >&2; exit 1; }
t0=$(uptime_s); c0=$(cpu_ticks)
sleep "$seconds"
[ -r "/proc/$pid/stat" ] || { echo "process $pid exited during measurement" >&2; exit 1; }
t1=$(uptime_s); c1=$(cpu_ticks)
hwm=$(awk '/^VmHWM:/ { print $2 }' "/proc/$pid/status")

awk -v c0="$c0" -v c1="$c1" -v t0="$t0" -v t1="$t1" -v hz="$hz" -v hwm="$hwm" -v pid="$pid" 'BEGIN {
    elapsed = t1 - t0
    printf "pid %s: elapsed %.1f s, CPU %.2f%% of one core, peak memory (VmHWM) %.1f MB\n",
        pid, elapsed, (c1 - c0) / hz / elapsed * 100, hwm / 1024
}'
