#!/bin/bash
# Read-only, offline inventory for macOS. No sudo, installs, downloads, file creation,
# secret/config inspection, service starts, or port binding. Run from a trusted shell.
set -u
export LC_ALL=C
if [ "$(/usr/bin/uname -s 2>/dev/null)" != Darwin ]; then
  printf '%s\n' 'MAC_CHECK=NOT_MAC; run on the actual Mac, not a cloud runner.'
  exit 2
fi
# Output only coarse machine attributes, version numbers and status.
safe_version() {
  printf '%s\n' "$1" | /usr/bin/grep -Eo '[0-9]+\.[0-9]+(\.[0-9]+)?' | /usr/bin/head -n 1
}
ver=$(/usr/bin/sw_vers -productVersion 2>/dev/null || true)
printf 'macOS=%s\n' "$(safe_version "$ver")"
arch=$(/usr/bin/uname -m 2>/dev/null || true)
case "$arch" in arm64|x86_64) printf 'shell_arch=%s\n' "$arch";; *) printf 'shell_arch=UNKNOWN\n';; esac
arm=$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || true)
translated=$(/usr/sbin/sysctl -n sysctl.proc_translated 2>/dev/null || true)
if [ "$arm" = 1 ]; then printf 'hardware=APPLE_SILICON\n'; elif [ "$arch" = x86_64 ]; then printf 'hardware=INTEL_OR_UNKNOWN\n'; else printf 'hardware=UNKNOWN\n'; fi
if [ "$translated" = 1 ]; then printf 'rosetta=YES\n'; else printf 'rosetta=NO_OR_UNKNOWN\n'; fi
if [ "$(/usr/bin/id -u)" = 0 ]; then printf 'nonroot=NO\n'; else printf 'nonroot=YES\n'; fi
ram=$(/usr/sbin/sysctl -n hw.memsize 2>/dev/null || true)
case "$ram" in ''|*[!0-9]*) printf 'RAM_GiB=UNKNOWN\n';; *) printf 'RAM_GiB=%s\n' "$((ram / 1073741824))";; esac
disk=$(/bin/df -Pk "$HOME" 2>/dev/null | /usr/bin/awk 'NR==2 && $4 ~ /^[0-9]+$/ {printf "%d", $4/1048576}')
case "$disk" in ''|*[!0-9]*) printf 'free_disk_GiB=UNKNOWN\n';; *) printf 'free_disk_GiB=%s\n' "$disk";; esac
fv=$(/usr/bin/fdesetup status 2>/dev/null || true)
case "$fv" in *"FileVault is On."*) printf 'FileVault=ON\n';; *"FileVault is Off."*) printf 'FileVault=OFF\n';; *) printf 'FileVault=UNKNOWN\n';; esac
for b in node npm git brew initdb pg_ctl pg_controldata postgres psql pg_dump pg_restore pg_dumpall openssl; do
  if ! command -v "$b" >/dev/null 2>&1; then printf '%s=MISSING_FROM_PATH\n' "$b"; continue; fi
  case "$b" in
    npm|git|brew) printf '%s=PRESENT_ON_PATH\n' "$b";;
    openssl)
      raw=$(openssl version 2>/dev/null || true)
      case "$raw" in OpenSSL\ *) family=OpenSSL;; LibreSSL\ *) family=LibreSSL;; *) family=UNKNOWN;; esac
      printf 'openssl=%s_%s\n' "$family" "$(safe_version "$raw")"
      if openssl req -help 2>&1 | /usr/bin/grep -q -- '-addext'; then printf 'openssl_addext=PRESENT\n'; else printf 'openssl_addext=NOT_DETECTED\n'; fi;;
    *) raw=$("$b" --version 2>/dev/null || true); version=$(safe_version "$raw"); printf '%s=%s\n' "$b" "${version:-VERSION_UNKNOWN}";;
  esac
done
printf '%s\n' 'MAC_CHECK=INVENTORY_ONLY; no installation or pilot approval implied.'
