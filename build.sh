#!/bin/sh
# Builds box and box-mcp: ./build.sh [FILE], by default /usr/local/bin/box. box-mcp goes next to it, as FILE-mcp. The helper comes first, because box contains it.
# Always without cgo: the helper changes the privileges of all its threads, which Go only does without it.
set -e
cd "$(dirname "$0")"
export CGO_ENABLED=0
parts=internal/parts
go build -trimpath -ldflags='-s -w' -o $parts/helper.bin ./cmd/box-helper
# With a C compiler, also build the two libraries again. It is not needed otherwise: memory.bin and fresh.bin are included.
if command -v gcc >/dev/null; then
	for part in memory fresh; do
		gcc -O2 -Wall -Wextra -fPIC -shared -nostdlib -ffreestanding -fvisibility=hidden -fno-builtin -D_GNU_SOURCE \
			-Wl,-soname,box-$part.so -Wl,-z,now -s -o $parts/$part.bin $parts/src/$part.c
	done
fi
for part in helper memory fresh; do
	sha256sum <$parts/$part.bin | cut -c1-16 >$parts/$part.sum
done
version=${BOX_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo unknown)}
go build -trimpath -ldflags="-s -w -X main.version=$version" -o "${1:-/usr/local/bin/box}" ./cmd/box
go build -trimpath -ldflags='-s -w' -o "${1:-/usr/local/bin/box}-mcp" ./cmd/box-mcp
