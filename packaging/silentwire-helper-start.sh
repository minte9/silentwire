#!/bin/sh
# SilentWire helper wrapper (FR-004, ADR-0007), installed as
# /usr/lib/silentwire/silentwire-helper-start and started only by pkexec, as root,
# after administrator authentication (polkit action org.silentwire.show-all-processes).
#
# It immediately drops to user nobody (numeric 65534, so no name lookup runs as
# root) with exactly two capabilities, CAP_DAC_READ_SEARCH (list other users'
# /proc/<pid>/fd) and CAP_SYS_PTRACE (read descriptor and exe links), an empty
# bounding set otherwise, no supplementary groups and no_new_privs, then runs the
# helper. Note: these capabilities are root-equivalent if the helper were
# compromised (ADR-0007 §3). Arguments and environment are not used.
set -eu
# Exit code 70: the start chain is broken (distinct from pkexec's 126/127).
[ -x /usr/bin/setpriv ] && [ -x /usr/lib/silentwire/silentwire-helper ] || exit 70
# No core dumps: a crash must not write other users' process data to disk.
ulimit -c 0
exec /usr/bin/setpriv \
    --reuid=65534 --regid=65534 --clear-groups \
    --bounding-set=-all,+dac_read_search,+sys_ptrace \
    --inh-caps=-all,+dac_read_search,+sys_ptrace \
    --ambient-caps=-all,+dac_read_search,+sys_ptrace \
    --no-new-privs \
    /usr/lib/silentwire/silentwire-helper
