#!/usr/bin/env bash
# FR-001 validation: compares silentwire-probe output with `ss -tunaep` (unprivileged).
#
# Usage: scripts/compare-ss.sh [ROUNDS]   (default 3)
#
# Each round takes four listings in this order: probe (P1), ss (S1), probe (P2),
# ss (S2). All listings are normalised to
#
#     protocol state local remote owner-uid inode processes
#
# and two checks are made, each against the listing taken between its two samples:
#
#   A. sockets present in both P1 and P2 (stable) must appear identically in S1;
#   B. sockets present in both S1 and S2 (stable) must appear identically in P2.
#
# Sockets that appear in only one of a pair are excluded as timing effects.
#
# ss conventions handled during normalisation:
#   - `%interface` suffixes are removed (not available in /proc/net);
#   - `*:port` (dual-stack IPv6 wildcard) becomes `[::]:port`;
#   - a peer of the form `<addr>:*` means "not connected" and becomes `*`;
#   - `uid:N` gives the owner. ss omits `uid:0`, so a missing uid means 0, except for
#     kernel timewait minisockets (`timer:(timewait,...)`: TIME-WAIT and orphaned
#     FIN-WAIT-2), whose owner is unknown;
#   - `ino:0` becomes `-` (no inode);
#   - for SYN-RECV request sockets the owner is not compared (`-` on both sides):
#     /proc/net reports the listener's UID while ss (netlink) reports none;
#   - processes: `users:(("name",pid=N,fd=M),...)` becomes `name/pid,...`, one entry
#     per PID, sorted by PID, with spaces, commas and backslashes escaped as the probe
#     does; no `users:` means `unknown` (inode present) or `-` (no inode). Both tools
#     run unprivileged and see the same processes.
#
# Limitations of the process comparison (they can only cause false FAILs, never false
# PASSes): names with control or invisible characters are escaped differently by the
# probe; names containing `"` or `",pid=` are not parsed reliably from ss output.
# All differences are printed through `cat -v`, so names cannot inject terminal
# escape sequences.
#
# Finally, usernames printed by the probe are checked against /etc/passwd and
# compared with `getent passwd` for information. Note: `getent` uses the system's
# NSS configuration, which on LDAP/SSSD machines may contact a directory server.
# Printed names are passed through `cat -v` so control characters cannot reach the
# terminal.
#
# Exit status: 0 if every round passes, 1 otherwise.
set -euo pipefail
cd "$(dirname "$0")/.."

rounds="${1:-3}"
if ! [[ "$rounds" =~ ^[1-9][0-9]?$ ]]; then
    echo "usage: $0 [ROUNDS 1-99]" >&2
    exit 2
fi

if ! command -v cargo >/dev/null 2>&1; then
    # shellcheck source=/dev/null
    . "$HOME/.cargo/env"
fi
cargo build --release --locked -q -p silentwire-probe
probe=target/release/silentwire-probe

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

normalise_probe() {
    awk '$1 == "PROTO" || $1 ~ /^#/ { next }
         { owner = ($2 == "SYN-RECV") ? "-" : $5; print $1, $2, $3, $4, owner, $7, $8 }' | sort
}

normalise_ss() {
    awk 'NR == 1 { next }
    function esc(s,   i, c, out) {
        out = ""
        for (i = 1; i <= length(s); i++) {
            c = substr(s, i, 1)
            if (c == " ") out = out "\\u{20}"
            else if (c == ",") out = out "\\u{2c}"
            else if (c == "/") out = out "\\u{2f}"
            else if (c == "\\") out = out "\\\\"
            else out = out c
        }
        return out
    }
    function processes(line, ino,   u, item, q, name, pid, n, i, j, seen, names, pids, t, out) {
        if (!match(line, /users:\(\(.*\)\)/)) return (ino == "-") ? "-" : "unknown"
        u = substr(line, RSTART, RLENGTH)
        n = 0
        while (match(u, /\("[^"]*",pid=[0-9]+/)) {
            item = substr(u, RSTART + 2, RLENGTH - 2)
            u = substr(u, RSTART + RLENGTH)
            q = index(item, "\",pid=")
            name = substr(item, 1, q - 1); pid = substr(item, q + 6) + 0
            if (pid in seen) continue
            seen[pid] = 1; n++; names[n] = name; pids[n] = pid
        }
        for (i = 2; i <= n; i++)
            for (j = i; j > 1 && pids[j - 1] > pids[j]; j--) {
                t = pids[j]; pids[j] = pids[j - 1]; pids[j - 1] = t
                t = names[j]; names[j] = names[j - 1]; names[j - 1] = t
            }
        out = ""
        for (i = 1; i <= n; i++) out = out (i > 1 ? "," : "") esc(names[i]) "/" pids[i]
        return out
    }
    function strip_iface(a,   i) {
        i = index(a, "%")
        if (i == 0) return a
        match(a, /:[^:]*$/)
        return substr(a, 1, i - 1) substr(a, RSTART)
    }
    {
        local = strip_iface($5); peer = strip_iface($6)
        sub(/^\*:/, "[::]:", local)
        if (peer ~ /:\*$/) peer = "*"
        uid = ""; ino = "-"
        for (f = 7; f <= NF; f++) {
            if ($f ~ /^uid:/) uid = substr($f, 5)
            if ($f ~ /^ino:/ && $f != "ino:0") ino = substr($f, 5)
        }
        if (uid == "") uid = (index($0, "timer:(timewait") > 0) ? "unknown" : "0"
        if ($2 == "SYN-RECV") uid = "-"
        print $1, $2, local, peer, uid, ino, processes($0, ino)
    }' | sort
}

failed=0
for round in $(seq 1 "$rounds"); do
    "$probe" > "$work/p1.raw"
    ss -tunaep | normalise_ss > "$work/s1"
    "$probe" > "$work/p2.raw"
    ss -tunaep | normalise_ss > "$work/s2"
    normalise_probe < "$work/p1.raw" > "$work/p1"
    normalise_probe < "$work/p2.raw" > "$work/p2"

    comm -12 "$work/p1" "$work/p2" > "$work/stable_probe"
    comm -12 "$work/s1" "$work/s2" > "$work/stable_ss"
    comm -23 "$work/stable_probe" "$work/s1" > "$work/missing_in_ss"
    comm -23 "$work/stable_ss" "$work/p2" > "$work/missing_in_probe"

    a=$(wc -l < "$work/missing_in_ss")
    b=$(wc -l < "$work/missing_in_probe")
    printf 'round %d: probe %d/%d sockets (stable %d), ss %d/%d (stable %d); A differences: %d, B differences: %d\n' \
        "$round" "$(wc -l < "$work/p1")" "$(wc -l < "$work/p2")" "$(wc -l < "$work/stable_probe")" \
        "$(wc -l < "$work/s1")" "$(wc -l < "$work/s2")" "$(wc -l < "$work/stable_ss")" "$a" "$b"
    if [ "$a" -ne 0 ]; then
        echo "  A: stable probe sockets not found identically in ss:"
        sed 's/^/    /' "$work/missing_in_ss" | cat -v
    fi
    if [ "$b" -ne 0 ]; then
        echo "  B: stable ss sockets not found identically in probe:"
        sed 's/^/    /' "$work/missing_in_probe" | cat -v
    fi
    if [ "$a" -ne 0 ] || [ "$b" -ne 0 ]; then failed=1; fi
    grep -E '^# (source|processes)' "$work/p1.raw" | sed 's/^/  /' | cat -v
done

echo "usernames (probe vs /etc/passwd, getent for information):"
# The loop reads from process substitution, not a pipe, so `failed` is not lost in a
# subshell.
while read -r uid user; do
    expected=$(awk -F: -v u="$uid" '$3 == u { print $1; exit }' /etc/passwd)
    [ -n "$expected" ] || expected="$uid"
    nss=$(getent passwd "$uid" | cut -d: -f1 || true)
    status=ok
    if [ "$user" != "$expected" ]; then status=MISMATCH; failed=1; fi
    printf '  uid %-6s probe=%-20s passwd=%-20s getent=%-20s %s\n' \
        "$uid" "$user" "$expected" "${nss:--}" "$status" | cat -v
done < <(awk '$1 != "PROTO" && $1 !~ /^#/ && $5 != "unknown" { print $5, $6 }' "$work/p1.raw" | sort -u -n)

if [ "$failed" -eq 0 ]; then
    echo "RESULT: PASS"
else
    echo "RESULT: FAIL"
fi
exit "$failed"
