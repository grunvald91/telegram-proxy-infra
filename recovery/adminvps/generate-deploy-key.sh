#!/usr/bin/env bash
# Run only on a trusted device, never on a server under investigation.
set -euo pipefail
umask 077
if [[ $# != 2 ]] || [[ "$1" != fi && "$1" != de ]] || [[ "$2" != /* ]]; then
  printf 'Usage: %s fi|de /absolute/path/to/trusted-private-directory\n' "$0" >&2
  exit 2
fi
node="$1"
parent="$2"
if [[ ! -d "$parent" || -L "$parent" ]]; then
  printf 'Use an existing, trusted private directory (not a symlink).\n' >&2
  exit 2
fi
keydir=$(mktemp -d "$parent/adminvps-$node-recovery.XXXXXXXX")
key="$keydir/deploy_ed25519"
if ! ssh-keygen -q -t ed25519 -N '' -C "adminvps-$node-recovery-deploy" -f "$key"; then
  rm -f -- "$key" "$key.pub"
  rmdir -- "$keydir"
  exit 1
fi
chmod 600 "$key"
printf 'Private key file (never print or commit it): %s\nPublic key file: %s\nPublic fingerprint: ' "$key" "$key.pub"
ssh-keygen -lf "$key.pub" | awk '{print $2}'
