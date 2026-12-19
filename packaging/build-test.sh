#!/bin/bash
# Checks that packaging/build.sh gives the same bytes for one commit wherever and whenever it runs, so
# a release run again for its tag finds the SHA256SUMS it published. It builds the packages for amd64
# and arm64 twice from the same inputs and SOURCE_DATE_EPOCH: once from this checkout under umask
# 022, and once from a copy of packaging/ and tooling/nfpm whose files are dated a year later and
# carry group write, under umask 002, as another runner's checkout would be. The six package files of
# the two builds must have the same SHA-256, and the .rpm must record the build host the nfpm
# configuration names, not the name of the host that built it.
#
# It needs no root and no network beyond what building the pinned nfpm takes.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

epoch=1700000000
version=v0.1.0-dev.1

# The inputs build.sh packages: any executable named sluice and Go's licence.
mkdir -p "$work/inputs"
printf '#!/bin/sh\necho sluice\n' >"$work/inputs/sluice"
chmod 0755 "$work/inputs/sluice"
cp "$(go env GOROOT)/LICENSE" "$work/inputs/LICENSE-go"

# The other checkout: the same files at other times and modes.
mkdir -p "$work/other/tooling"
cp -R "$here" "$work/other/packaging"
cp -R "$root/tooling/nfpm" "$work/other/tooling/nfpm"
find "$work/other" -type f -exec chmod g+w {} +
find "$work/other" -exec touch -h -d "@$((epoch + 365 * 86400))" {} +

for arch in amd64 arm64; do
  (umask 0022 && SOURCE_DATE_EPOCH=$epoch "$here/build.sh" "$version" "$arch" "$work/inputs" "$work/a")
  (umask 0002 && SOURCE_DATE_EPOCH=$epoch "$work/other/packaging/build.sh" "$version" "$arch" "$work/inputs" "$work/b")
done

a=$(cd "$work/a" && sha256sum -- *)
b=$(cd "$work/b" && sha256sum -- *)
n=$(printf '%s\n' "$a" | wc -l)
if [ "$n" -ne 6 ]; then
  echo "build-test: the first build made $n package file(s), not 6" >&2
  exit 1
fi
if [ "$a" != "$b" ]; then
  diff <(printf '%s\n' "$a") <(printf '%s\n' "$b") >&2 || true
  echo "build-test: two builds of the same inputs at one SOURCE_DATE_EPOCH differ in the files above" >&2
  exit 1
fi

# An .rpm's header is not compressed, so the build host it records is there as it is.
host=$(sed -n 's/^ *buildhost: *//p' "$here/nfpm/sluice.yaml")
if [ -z "$host" ]; then
  echo "build-test: packaging/nfpm/sluice.yaml names no rpm buildhost, so the .rpm records the host's name" >&2
  exit 1
fi
for rpm in "$work"/a/*.rpm; do
  if ! grep -qaF "$host" "$rpm"; then
    echo "build-test: $(basename "$rpm") does not record the build host $host" >&2
    exit 1
  fi
done

echo "build-test: two builds of the 6 package files of sluice $version agree:"
printf '%s\n' "$a"
