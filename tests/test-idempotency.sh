#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../config/modules/common.sh
source "$ROOT/config/modules/common.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
TARGET="$TMP_DIR/managed.conf"
SOURCE="$TMP_DIR/source.conf"

write_file_if_changed "$TARGET" 0640 <<'CONTENT'
managed-setting=true
CONTENT
[[ "$WRITE_CHANGED" == true ]] || { echo "FAIL: first write should report changed" >&2; exit 1; }
FIRST_INODE="$(stat -c '%i' "$TARGET")"
FIRST_MTIME="$(stat -c '%y' "$TARGET")"
[[ "$(stat -c '%a' "$TARGET")" == "640" ]] || { echo "FAIL: first write mode incorrect" >&2; exit 1; }

write_file_if_changed "$TARGET" 0640 <<'CONTENT'
managed-setting=true
CONTENT
[[ "$WRITE_CHANGED" == false ]] || { echo "FAIL: identical write should be a no-op" >&2; exit 1; }
[[ "$(stat -c '%i' "$TARGET")" == "$FIRST_INODE" ]] || { echo "FAIL: identical write replaced the file" >&2; exit 1; }
[[ "$(stat -c '%y' "$TARGET")" == "$FIRST_MTIME" ]] || { echo "FAIL: identical write changed file mtime" >&2; exit 1; }

chmod 0600 "$TARGET"
write_file_if_changed "$TARGET" 0640 <<'CONTENT'
managed-setting=true
CONTENT
[[ "$WRITE_CHANGED" == true ]] || { echo "FAIL: permission drift should be corrected" >&2; exit 1; }
[[ "$(stat -c '%a' "$TARGET")" == "640" ]] || { echo "FAIL: mode was not corrected" >&2; exit 1; }

printf '%s\n' 'copied-content' > "$SOURCE"
install_file_if_changed "$SOURCE" "$TARGET" 0640
[[ "$WRITE_CHANGED" == true ]] || { echo "FAIL: changed source should be installed" >&2; exit 1; }
COPY_INODE="$(stat -c '%i' "$TARGET")"
COPY_MTIME="$(stat -c '%y' "$TARGET")"

install_file_if_changed "$SOURCE" "$TARGET" 0640
[[ "$WRITE_CHANGED" == false ]] || { echo "FAIL: identical source install should be a no-op" >&2; exit 1; }
[[ "$(stat -c '%i' "$TARGET")" == "$COPY_INODE" ]] || { echo "FAIL: identical source install replaced the file" >&2; exit 1; }
[[ "$(stat -c '%y' "$TARGET")" == "$COPY_MTIME" ]] || { echo "FAIL: identical source install changed mtime" >&2; exit 1; }

echo "PASS: managed writes are atomic and leave identical files untouched"
