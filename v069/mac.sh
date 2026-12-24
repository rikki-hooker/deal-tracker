#!/bin/sh
# Mac foreground manager. No installs, login items, global service, or public port.
set -eu
if [ "$(uname -s)" != Darwin ] || [ "$#" -lt 1 ]; then
  printf '%s\n' 'Usage: sh v069/mac.sh start|stop|status|copy-key|backup|rotate-key|recover-key [absolute-source-root] [arguments]' >&2
  exit 2
fi
export PATH="/opt/homebrew/opt/node@22/bin:/opt/homebrew/opt/postgresql@16/bin:/opt/homebrew/opt/openssl@3/bin:/usr/bin:/bin:/usr/sbin:/sbin"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
cd "$here/.."
action=$1
shift
if [ "$#" -eq 0 ]; then
  root="$HOME/DealTrackerV069Fictional"
  if [ "$action" = backup ]; then
    set -- "$HOME/DealTrackerV069Backups" "$HOME/DealTrackerV069Keys/tracker.key"
  fi
else
  root=$1
  shift
fi
exec node v069/manage.js "$action" "$root" "$@"
