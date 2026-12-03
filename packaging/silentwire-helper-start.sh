#!/bin/sh
# SilentWire helper wrapper (FR-004, ADR-0007), installed as
# /usr/lib/silentwire/silentwire-helper-start and started only by pkexec, as root,
# after administrator authentication (polkit action org.silentwire.show-all-processes).
#
# It runs the helper, which first drops to user nobody (numeric 65534) with exactly
# two capabilities, CAP_DAC_READ_SEARCH (list other users' /proc/<pid>/fd) and
# CAP_SYS_PTRACE (read descriptor and exe links), an empty bounding set otherwise,
# no supplementary groups and no_new_privs, and checks the result before it reads
# any input (D95; the drop no longer uses setpriv, which fails on kernels with more
# capabilities than its library knows). Note: these capabilities are
# root-equivalent if the helper were compromised (ADR-0007 §3). Arguments and
# environment are not used.
set -eu
# Exit code 70: the start chain is broken (distinct from pkexec's 126/127 and the
# helper's 71/72).
[ -x /usr/lib/silentwire/silentwire-helper ] || exit 70
# No core dumps: a crash must not write other users' process data to disk.
ulimit -c 0
exec /usr/lib/silentwire/silentwire-helper
