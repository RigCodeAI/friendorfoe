#!/bin/sh
# Fetch the public evaluation data into eval-data/ and verify its checksum.
# The data is not vendored; see eval-data/README.md for sources and licences.
set -eu
cd "$(dirname "$0")/.."

dir=eval-data/httpparams
url=https://raw.githubusercontent.com/Morzeux/HttpParamsDataset/master
sum=a4e62ba13435ad3dd583c5790db2175629020fc41c56e1b26baa02a9ae45f03d

mkdir -p "$dir"
[ -f "$dir/payload_full.csv" ] || curl -sSfL -o "$dir/payload_full.csv" "$url/payload_full.csv"
[ -f "$dir/LICENSE" ] || curl -sSfL -o "$dir/LICENSE" "$url/LICENSE"

if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$dir/payload_full.csv" | cut -d' ' -f1)
else
    actual=$(shasum -a 256 "$dir/payload_full.csv" | cut -d' ' -f1)
fi
if [ "$actual" != "$sum" ]; then
    echo "checksum mismatch for $dir/payload_full.csv" >&2
    echo "  expected $sum" >&2
    echo "  actual   $actual" >&2
    exit 1
fi
echo "ok  $dir/payload_full.csv"
