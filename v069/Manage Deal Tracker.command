#!/bin/sh
# Double-click after explicit chmod approval; default V0.6.9 fictional cluster only.
set -u
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P) || exit 1
printf '\nTEAM ELYSSE — Deal Tracker V0.6.9 (fictional only)\n'
printf '%s\n' '1. Start (leave this window open)' '2. Stop gracefully' '3. Status and backup verification record' '4. Copy local sign-in key privately' '5. Create and verify encrypted backup' '6. Exit'
printf 'Choose an action: '
IFS= read -r choice || exit 1
case "$choice" in
 1) action=start;;
 2) action=stop;;
 3) action=status;;
 4) action=copy-key;;
 5) action=backup;;
 6) exit 0;;
 *) printf '%s\n' 'Invalid selection';exit 2;;
esac
sh "$here/mac.sh" "$action"
result=$?
printf '\nPress Return to close this window.\n'
IFS= read -r unused
exit "$result"
