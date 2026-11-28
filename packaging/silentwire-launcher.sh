#!/bin/sh
# SilentWire launcher (installed as /usr/bin/silentwire).
#
# Mesa's OpenGL driver looks up the current user through the system name service to
# find its shader cache when XDG_CACHE_HOME is unset (D40). Setting the standard
# default avoids that lookup; nothing else changes. The default is only set for an
# absolute HOME (the XDG specification ignores relative paths). The application runs
# with the invoking user's privileges.
case "${HOME:-}" in
    /*)
        : "${XDG_CACHE_HOME:=$HOME/.cache}"
        export XDG_CACHE_HOME
        ;;
esac
exec /usr/lib/silentwire/silentwire "$@"
