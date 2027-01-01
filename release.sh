#!/bin/sh
# Makes the files of a release: ./release.sh VERSION [FOLDER], by default in dist.
# To publish one, push a tag such as v0.1.0; .github/workflows/release.yml then runs this on GitHub.
set -e
cd "$(dirname "$0")"
version=${1:?say which version, such as v0.1.0}
out=${2:-dist}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out" "$work/box"
BOX_VERSION=$version ./build.sh "$work/box/box"
cp README.md LICENSE THIRD_PARTY_NOTICES.md "$work/box/"
tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -c box | gzip -9n >"$out/box-linux-amd64.tar.gz"
sum=$(sha256sum <"$out/box-linux-amd64.tar.gz" | cut -c1-64)
sed -e "s/^VERSION=$/VERSION=$version/" -e "s/^SHA256=$/SHA256=$sum/" install.sh >"$out/install.sh"
(cd "$out" && sha256sum box-linux-amd64.tar.gz install.sh >SHA256SUMS)
