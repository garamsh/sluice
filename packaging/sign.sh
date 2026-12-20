#!/bin/bash
# Signs the package files and SHA256SUMS of a release that `make release` wrote, with the project's
# OpenPGP key, by each format's own tool (docs/architecture/adr/0010): rpmsign puts a header
# signature in each .rpm, gpg writes a detached <file>.sig beside each Arch package, which
# `pacman -U` reads, the public key is written as sluice.asc, and SHA256SUMS is written again over
# every file, those among them, and signed as SHA256SUMS.asc, which covers the .deb files and the
# tarballs. It then checks each signature with sluice.asc alone: rpmkeys --checksig against an rpm
# database that imported only that key, and gpgv against a keyring of only that key.
#
# The key is the armored OpenPGP secret key in PACKAGES_SIGNING_KEY, with its passphrase, if it has
# one, in PACKAGES_SIGNING_PASSPHRASE. It is imported into a GNUPGHOME of its own, removed when the
# script exits, and nothing here makes a key. Without it a pre-release (a tag with a "-") is left
# unsigned, which the script says, and a release fails.
#
# Every signature is dated <time>, the release commit's time in Unix seconds, or the signing key's
# creation if that is later (a reader refuses a signature older than its key), so a second run over
# the same build with the same key writes the same bytes, which the release workflow's comparison
# with a published release needs. SHA256SUMS is signed twice and the script fails if the two differ.
#
# Usage: sign.sh <dir> <tag> <time>
# It needs gpg, gpgv, gpgconf, rpmsign and rpmkeys.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <dir> <tag> <time>" >&2
  exit 2
fi
dir=$(cd "$1" && pwd)
tag=$2
time=$3
case "$time" in
  '' | *[!0-9]*) echo "sign: the time $time is not a number of Unix seconds" >&2; exit 2 ;;
esac

if [ -z "${PACKAGES_SIGNING_KEY:-}" ]; then
  case "$tag" in
    *-*)
      echo "sign: PACKAGES_SIGNING_KEY is not set, so the package files of the pre-release $tag are not signed; SHA256SUMS and its cosign signature cover them"
      exit 0
      ;;
  esac
  echo "sign: PACKAGES_SIGNING_KEY is not set, and every package file of the release $tag is signed with it (docs/architecture/adr/0010)" >&2
  exit 1
fi
for tool in gpg gpgv gpgconf rpmsign rpmkeys; do
  command -v "$tool" >/dev/null || { echo "sign: $tool is not installed" >&2; exit 1; }
done

# The directory is as make release wrote it: SHA256SUMS lists every other file, and each matches.
[ -s "$dir/SHA256SUMS" ] || { echo "sign: $dir/SHA256SUMS is missing or empty" >&2; exit 1; }
(cd "$dir" && sha256sum --quiet --check SHA256SUMS) || { echo "sign: $dir does not match its SHA256SUMS" >&2; exit 1; }
listed=$(awk '{sub(/^\*/, "", $2); print $2}' "$dir/SHA256SUMS")
present=$(cd "$dir" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\n' | sort)
if [ "$listed" != "$(printf '%s\n' "$listed" | sort)" ] || [ "$present" != "$(printf '%s\n' "$listed" | sort)" ]; then
  echo "sign: the files of $dir are not those its SHA256SUMS lists" >&2
  exit 1
fi
rpms=()
archs=()
while read -r name; do
  case "$name" in
    *.rpm) rpms+=("$dir/$name") ;;
    *.pkg.tar.zst) archs+=("$dir/$name") ;;
    *.sig | *.asc) echo "sign: $dir holds $name, so it is signed already" >&2; exit 1 ;;
  esac
done <<<"$listed"
if [ "${#rpms[@]}" -eq 0 ] || [ "${#archs[@]}" -eq 0 ]; then
  echo "sign: $dir holds ${#rpms[@]} .rpm and ${#archs[@]} Arch package file(s); both are needed" >&2
  exit 1
fi

# gpg-agent's socket is named under GNUPGHOME, which keeps the path short.
GNUPGHOME=$(mktemp -d /tmp/sluice-sign.XXXXXX)
export GNUPGHOME
trap 'gpgconf --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT
pass=$GNUPGHOME/passphrase
(umask 077 && printf '%s' "${PACKAGES_SIGNING_PASSPHRASE:-}" >"$pass")
printf '%s\n' "$PACKAGES_SIGNING_KEY" | gpg --batch --quiet --import \
  || { echo "sign: PACKAGES_SIGNING_KEY does not import as an OpenPGP secret key" >&2; exit 1; }

# The key holds one primary key. The signing key is, of it and its subkeys, the newest that can sign
# and is neither expired, revoked, disabled nor invalid, as gpg chooses. Each sec and ssb line of the
# listing is followed by the fpr line of its fingerprint.
listing=$(gpg --batch --with-colons --fixed-list-mode --list-secret-keys)
primaries=$(awk -F: '$1 == "sec" {want = 1; next} $1 == "fpr" && want {print $10; want = 0}' <<<"$listing")
if [ "$(printf '%s' "$primaries" | grep -c .)" -ne 1 ]; then
  echo "sign: PACKAGES_SIGNING_KEY holds $(printf '%s' "$primaries" | grep -c .) secret key(s), not one" >&2
  exit 1
fi
primary=$primaries
read -r signer created expires < <(awk -F: '
  $1 == "sec" || $1 == "ssb" {
    usable = ($12 ~ /s/ && $2 !~ /[erdi]/); created = $6; expires = $7; want = 1; next
  }
  $1 == "fpr" && want {
    if (usable && created + 0 >= best) {best = created + 0; line = $10 " " created " " (expires == "" ? 0 : expires)}
    want = 0
  }
  END {if (line != "") print line}' <<<"$listing") || true
if [ -z "${signer:-}" ]; then
  echo "sign: the key $primary has no key that can sign" >&2
  exit 1
fi
at=$time
if [ "$created" -gt "$at" ]; then
  at=$created
fi
if [ "$expires" -ne 0 ] && [ "$at" -ge "$expires" ]; then
  echo "sign: the signing key $signer expired at $(date -u -d "@$expires" +%FT%TZ), before the signature time $(date -u -d "@$at" +%FT%TZ)" >&2
  exit 1
fi
echo "sign: signing with the key $primary, its signing key $signer, every signature dated $(date -u -d "@$at" +%FT%TZ)"
faked="$at!"
gpg_sign=(gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file "$pass"
  --faked-system-time "$faked" --digest-algo SHA512 --local-user "$signer!")

rpmsign --addsign \
  --define "_gpg_name $signer!" \
  --define "_gpg_path $GNUPGHOME" \
  --define "_gpg_digest_algo sha512" \
  --define "_gpg_sign_cmd_extra_args --batch --quiet --pinentry-mode loopback --passphrase-file $pass --faked-system-time $faked" \
  "${rpms[@]}" >/dev/null
for a in "${archs[@]}"; do
  "${gpg_sign[@]}" --detach-sign --output "$a.sig" "$a"
done
gpg --batch --armor --export-options export-minimal --export "$primary" >"$dir/sluice.asc"

# SHA256SUMS again, over every file but itself, in C order as make release writes it.
(cd "$dir" && rm SHA256SUMS && sha256sum -- * >"$GNUPGHOME/SHA256SUMS" && mv "$GNUPGHOME/SHA256SUMS" SHA256SUMS)
"${gpg_sign[@]}" --armor --detach-sign --output "$dir/SHA256SUMS.asc" "$dir/SHA256SUMS"
"${gpg_sign[@]}" --armor --detach-sign --output "$GNUPGHOME/again.asc" "$dir/SHA256SUMS"
if ! cmp -s "$dir/SHA256SUMS.asc" "$GNUPGHOME/again.asc"; then
  echo "sign: the key $signer signed SHA256SUMS twice at one time and the signatures differ, so a second run of the release could not repeat the published one" >&2
  exit 1
fi

# The checks a host runs, given only sluice.asc. An .rpm with no signature passes --checksig as
# "digests OK", so the line must name the signatures too.
check=$GNUPGHOME/check
mkdir -m 0700 "$check" "$check/rpmdb"
rpmkeys --dbpath "$check/rpmdb" --import "$dir/sluice.asc"
for f in "${rpms[@]}"; do
  out=$(rpmkeys --dbpath "$check/rpmdb" --checksig "$f")
  if [ "$out" != "$f: digests signatures OK" ]; then
    echo "sign: rpmkeys --checksig $(basename "$f") answered: $out" >&2
    exit 1
  fi
done
gpg --batch --dearmor --output "$check/sluice.gpg" "$dir/sluice.asc"
gpgv --quiet --keyring "$check/sluice.gpg" "$dir/SHA256SUMS.asc" "$dir/SHA256SUMS" \
  || { echo "sign: gpgv does not accept SHA256SUMS.asc with sluice.asc" >&2; exit 1; }
for a in "${archs[@]}"; do
  gpgv --quiet --keyring "$check/sluice.gpg" "$a.sig" "$a" \
    || { echo "sign: gpgv does not accept $(basename "$a").sig with sluice.asc" >&2; exit 1; }
done
(cd "$dir" && sha256sum --quiet --check SHA256SUMS)
echo "sign: ${#rpms[@]} .rpm and ${#archs[@]} Arch package file(s) and SHA256SUMS in $dir signed by $primary, checked with sluice.asc alone by rpmkeys and gpgv; SHA256SUMS lists $(wc -l <"$dir/SHA256SUMS") file(s)"
echo "sign: the key's fingerprint is $primary"
