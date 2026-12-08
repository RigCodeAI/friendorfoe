#!/usr/bin/env bash
# Checks that a release tag is consistent with the repo, then prints that
# version's CHANGELOG.md section (used as the GitHub release notes).
#
#   scripts/release-notes.sh v0.1.0
set -euo pipefail

tag="${1:?usage: release-notes.sh vX.Y.Z}"
root="$(cd "$(dirname "$0")/.." && pwd)"

if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
  echo "error: tag '$tag' is not of the form vX.Y.Z" >&2
  exit 1
fi
version="${tag#v}"

manifest="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$root/Cargo.toml")"
if [[ "$manifest" != "$version" ]]; then
  echo "error: tag is $version but Cargo.toml says '$manifest'" >&2
  exit 1
fi

# The Python package is versioned with the library.
python_manifest="$(sed -n '/^\[package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$root/bindings/python/Cargo.toml")"
if [[ "$python_manifest" != "$version" ]]; then
  echo "error: tag is $version but bindings/python/Cargo.toml says '$python_manifest'" >&2
  exit 1
fi

# So is the Node.js package, in its crate manifest and in package.json.
node_manifest="$(sed -n '/^\[package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$root/bindings/node/Cargo.toml")"
node_package="$(sed -n 's/^  "version": *"\(.*\)",$/\1/p' "$root/bindings/node/package.json")"
if [[ "$node_manifest" != "$version" || "$node_package" != "$version" ]]; then
  echo "error: tag is $version but bindings/node says '$node_manifest' (Cargo.toml) and '$node_package' (package.json)" >&2
  exit 1
fi

# And the Envoy sidecar.
envoy_manifest="$(sed -n '/^\[package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$root/integrations/envoy/Cargo.toml")"
if [[ "$envoy_manifest" != "$version" ]]; then
  echo "error: tag is $version but integrations/envoy/Cargo.toml says '$envoy_manifest'" >&2
  exit 1
fi

# The packages ship their own copies of the licence; they must match the repository's.
for binding in python node; do
  if ! cmp -s "$root/LICENSE.md" "$root/bindings/$binding/LICENSE.md"; then
    echo "error: bindings/$binding/LICENSE.md differs from LICENSE.md" >&2
    exit 1
  fi
done

# The section runs from "## X.Y.Z" or "## [X.Y.Z]" to the next "## " heading.
notes="$(awk -v v="$version" '
  /^## / {
    if (found) exit
    h = $2; gsub(/[\[\]]/, "", h)
    if (h == v) { found = 1; next }
  }
  found { print }
' "$root/CHANGELOG.md")"

if [[ -z "${notes//[[:space:]]/}" ]]; then
  echo "error: CHANGELOG.md has no section for $version" >&2
  exit 1
fi

printf '%s\n' "$notes"
