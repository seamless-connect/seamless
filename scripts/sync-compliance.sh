#!/usr/bin/env bash
# Vendors the Domain Connect compliance suite from DomainConnectApplyZone into
# internal/compliance/suite, pinned to one commit.
#
#   scripts/sync-compliance.sh <ref>
#
# <ref> is anything git can fetch from the upstream repository: a branch,
# a tag, a commit or a pull request head such as refs/pull/91/head.
set -euo pipefail

ref="${1:?usage: $0 <ref>}"
repo="https://github.com/Domain-Connect/DomainConnectApplyZone"
root="$(cd "$(dirname "$0")/.." && pwd)"
dest="$root/internal/compliance/suite"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

git -C "$tmp" init -q
git -C "$tmp" fetch -q --depth 1 "$repo.git" "$ref"
git -C "$tmp" checkout -q FETCH_HEAD
commit="$(git -C "$tmp" rev-parse HEAD)"

rm -rf "$dest"
mkdir -p "$dest"
cp -R "$tmp/compliance/." "$dest/"
cp "$tmp/LICENSE" "$dest/LICENSE"
cat > "$dest/SOURCE" <<SRC
repository: $repo
ref: $ref
commit: $commit
SRC

echo "compliance suite synced to $commit"
