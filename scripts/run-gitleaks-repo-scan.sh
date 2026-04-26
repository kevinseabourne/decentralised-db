#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for tool in git gitleaks; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Missing required tool: $tool" >&2
    exit 1
  fi
done

scan_dir="$(mktemp -d)"
tracked_list="$(mktemp)"
other_list="$(mktemp)"

cleanup() {
  rm -f "$tracked_list" "$other_list"
  rm -rf "$scan_dir"
}

trap cleanup EXIT

cd "$ROOT_DIR"
git ls-files -z --cached >"$tracked_list"
git ls-files -z --others --exclude-standard >"$other_list"

copy_paths() {
  local list_path="$1"
  local skip_untracked="${2:-0}"
  local path

  while IFS= read -r -d '' path; do
    if [[ "$skip_untracked" -eq 1 ]]; then
      case "$path" in
        .claude/*|local/*)
          continue
          ;;
      esac
    fi
    [[ -e "$ROOT_DIR/$path" ]] || continue
    mkdir -p "$scan_dir/$(dirname "$path")"
    cp -a "$ROOT_DIR/$path" "$scan_dir/$path"
  done <"$list_path"
}

copy_paths "$tracked_list"
copy_paths "$other_list" 1
gitleaks detect --source "$scan_dir" --no-git "$@"
