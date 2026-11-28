#!/bin/sh
# SilentWire helper wrapper (FR-004, ADR-0007), installed as
# /usr/lib/silentwire/silentwire-helper-start and started only by pkexec, as root,
# after administrator authentication (polkit action org.silentwire.show-all-processes).
#
# It immediately drops to user nobody with exactly two read capabilities,
# CAP_DAC_READ_SEARCH (list other users' /proc/<pid>/fd) and CAP_SYS_PTRACE (read
# descriptor and exe links), an empty bounding set otherwise, no supplementary groups
# and no_new_privs, then runs the helper. Arguments and environment are not used.
set -eu
exec /usr/bin/setpriv \
    --reuid=nobody --regid=nogroup --clear-groups \
    --bounding-set=-all,+dac_read_search,+sys_ptrace \
    --inh-caps=-all,+dac_read_search,+sys_ptrace \
    --ambient-caps=-all,+dac_read_search,+sys_ptrace \
    --no-new-privs \
    /usr/lib/silentwire/silentwire-helper
