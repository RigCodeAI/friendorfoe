#!/usr/bin/env bash
# One-time, by-hand first publish of the Node.js packages.
#
# npm can only set up tokenless (trusted) publishing for packages that already
# exist, so the very first version has to be published by a person. This
# downloads the addons the "Node addons" workflow built, assembles the root
# package and one package per platform, and publishes them from your machine
# with your own npm login and two-factor approval. After that, releases
# publish from CI.
#
#   scripts/npm-first-publish.sh --dry-run     # assemble and show, publish nothing
#   scripts/npm-first-publish.sh               # publish for real
#   scripts/npm-first-publish.sh --run 123456  # use a specific workflow run
set -euo pipefail

dry_run=""
run_id=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) dry_run="--dry-run" ;;
    --run) run_id="${2:?--run needs a workflow run id}"; shift ;;
    *) echo "usage: npm-first-publish.sh [--dry-run] [--run <id>]" >&2; exit 2 ;;
  esac
  shift
done

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/bindings/node"

for tool in gh npm node; do
  command -v "$tool" >/dev/null || { echo "error: $tool is not installed" >&2; exit 1; }
done
if [[ -n "$(git status --porcelain -- .)" ]]; then
  echo "error: bindings/node has uncommitted changes; commit or stash them first" >&2
  exit 1
fi
if [[ -z "$dry_run" ]] && ! npm whoami >/dev/null 2>&1; then
  echo "error: not logged in to npm; run 'npm login' first" >&2
  exit 1
fi

version="$(node -p "require('./package.json').version")"
commit="$(git rev-parse HEAD)"
if [[ -z "$run_id" ]]; then
  # The binaries must come from exactly the code being published.
  run_id="$(gh run list --workflow node-addons.yml --status success --commit "$commit" \
    --limit 1 --json databaseId --jq '.[0].databaseId // empty')"
  if [[ -z "$run_id" ]]; then
    echo "error: no successful 'Node addons' run for commit ${commit:0:7}." >&2
    echo "Start one with: gh workflow run node-addons.yml --ref main" >&2
    exit 1
  fi
fi

# Put package.json back however this ends: pre-publish rewrites it.
cleanup() { git checkout -q -- package.json; rm -rf artifacts npm; }
trap cleanup EXIT

rm -rf artifacts npm
echo "Downloading addons from workflow run $run_id ..."
gh run download "$run_id" --pattern 'addon-*' --dir artifacts
find artifacts -name '*.node' -mindepth 2 -exec mv {} artifacts/ \;

npm ci --no-audit --no-fund >/dev/null
npx napi create-npm-dirs >/dev/null
npx napi artifacts --output-dir artifacts >/dev/null
for dir in npm/*/; do cp LICENSE.md "$dir"; done
# Lists the platform packages as optional dependencies of the root package.
npx napi pre-publish -t npm --skip-optional-publish >/dev/null

echo
echo "Version $version, built from commit ${commit:0:7}. Packages:"
for dir in npm/*/; do
  printf '  %-34s %s\n' "$(node -p "require('./$dir/package.json').name")" \
    "$(du -h "$dir"/*.node | cut -f1 | tr -d ' ')"
done
echo "  $(node -p "require('./package.json').name")  (root)"
echo

if [[ -z "$dry_run" ]]; then
  echo "Publishing as npm user '$(npm whoami)'. These versions can never be replaced."
  read -r -p "Type the version ($version) to publish: " answer
  [[ "$answer" == "$version" ]] || { echo "Cancelled."; exit 1; }
fi

# Platform packages first, so the root package never points at a missing one.
for dir in npm/*/; do
  (cd "$dir" && npm publish --access public $dry_run)
done
npm publish --access public $dry_run

if [[ -z "$dry_run" ]]; then
  echo
  echo "Published. Next, on npmjs.com, add a trusted publisher to each of the"
  echo "packages above (RigCodeAI / friendorfoe / release.yml / environment npm)"
  echo "shortly before the next release: see CONTRIBUTING.md."
fi
