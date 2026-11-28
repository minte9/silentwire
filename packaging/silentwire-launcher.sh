#!/bin/sh
# SilentWire launcher (installed as /usr/bin/silentwire).
#
# Mesa's OpenGL driver looks up the current user through the system name service to
# find its shader cache when XDG_CACHE_HOME is unset (D40). Setting the standard
# default avoids that lookup; nothing else changes. The application runs with the
# invoking user's privileges.
: "${XDG_CACHE_HOME:=$HOME/.cache}"
export XDG_CACHE_HOME
exec /usr/lib/silentwire/silentwire "$@"
