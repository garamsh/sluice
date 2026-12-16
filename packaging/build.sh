#!/bin/bash
# Builds the .deb, the .rpm and the Arch package (.pkg.tar.zst) of sluice for one architecture with
# the nfpm that tooling/nfpm pins, from <inputs>, which holds the binary sluice built for linux on
# <arch> and LICENSE-go, Go's licence, into <out>. Every file is dated SOURCE_DATE_EPOCH, which the
# caller sets to the commit's time, so the packages do not depend on when they were built.
#
# Usage: build.sh <version> <arch> <inputs> <out>
# <version> is the release's tag, v and a semantic version, such as v0.1.0 or v0.1.0-dev.1; a
# pre-release starts with a letter, which pacman needs to sort it before the release. <arch> is
# amd64 or arm64.
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: $0 <version> <arch> <inputs> <out>" >&2
  exit 2
fi
version=$1
arch=$2
: "${SOURCE_DATE_EPOCH:?packages: SOURCE_DATE_EPOCH is not set; it is the time every file is dated}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
inputs=$(cd "$3" && pwd)
mkdir -p "$4"
out=$(cd "$4" && pwd)

if ! printf '%s' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z][0-9A-Za-z.]*)?$'; then
  echo "packages: the version $version is not v and a semantic version with no build metadata and no pre-release that starts with a digit" >&2
  exit 1
fi
case "$arch" in
  amd64 | arm64) ;;
  *) echo "packages: the architecture $arch is not amd64 or arm64" >&2; exit 1 ;;
esac
for f in sluice LICENSE-go; do
  if [ ! -f "$inputs/$f" ]; then
    echo "packages: $inputs/$f is missing" >&2
    exit 1
  fi
done
# In a .deb and an .rpm a pre-release's "-" is "~", which sorts before the release. pacman has no
# "~": the pre-release follows the version with nothing between, so 0.1.0dev.1, and pacman's vercmp
# sorts a version that goes on with a letter before the one that ends there.
plain=${version#v}
deb_version=${plain/-/\~}
arch_pkgver=${plain/-/}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$root/tooling/nfpm" && GOWORK=off go build -o "$work/nfpm" github.com/goreleaser/nfpm/v2/cmd/nfpm)

before=$(find "$out" -maxdepth 1 \( -name '*.deb' -o -name '*.rpm' -o -name '*.pkg.tar.zst' \) | wc -l)
for format in deb rpm archlinux; do
  pkg_version=$deb_version
  if [ "$format" = archlinux ]; then
    pkg_version=$arch_pkgver
  fi
  (cd "$here" && INPUTS=$inputs PACKAGING=$here PKG_VERSION=$pkg_version PKG_ARCH=$arch "$work/nfpm" package \
    --config "$here/nfpm/sluice.yaml" --packager "$format" --target "$out/" >/dev/null)
done
n=$(find "$out" -maxdepth 1 \( -name '*.deb' -o -name '*.rpm' -o -name '*.pkg.tar.zst' \) | wc -l)
echo "packages: $((n - before)) package file(s) of sluice $version for linux/$arch in $out" >&2
if [ "$((n - before))" -ne 3 ]; then
  echo "packages: expected 3, a .deb, an .rpm and a .pkg.tar.zst" >&2
  exit 1
fi
