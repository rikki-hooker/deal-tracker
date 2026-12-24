#!/bin/sh
# Explicit local fictional launch only; no installs, data creation or services.
set -eu
if [ "$(uname -s)" != Darwin ] || [ "$#" -ne 1 ]; then
  printf '%s\n' 'Usage on Mac: sh v067/start-local.sh /absolute/private/fictional-cluster' >&2
  exit 2
fi
case "$1" in /*) ;; *) printf '%s\n' 'Absolute cluster path required' >&2; exit 2;; esac
if [ ! -x /opt/homebrew/opt/node@22/bin/node ]; then
  printf '%s\n' 'Reviewed Apple Silicon Homebrew prerequisites required; nothing installed.' >&2
  exit 2
fi
export PATH="/opt/homebrew/opt/node@22/bin:/opt/homebrew/opt/postgresql@16/bin:/opt/homebrew/opt/openssl@3/bin:/usr/bin:/bin:/usr/sbin:/sbin"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
cd "$here/.."
exec node v064/local.js launch "$1"
