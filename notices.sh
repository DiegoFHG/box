#!/bin/bash
# Writes THIRD_PARTY_NOTICES.md: the licenses of everything built into box. Run it after changing go.mod or Go itself.
set -e
cd "$(dirname "$0")"
./build.sh /tmp/box-notices
T=$(mktemp -d)
add() { # name, folder: texts that are the same are kept once
	files=$(find "$2" -maxdepth 1 -type f | grep -iE '/(licen[sc]e|copying|notice|patents)[^/]*$' | sort)
	[ -n "$files" ] || { echo "no license found for $1" >&2; exit 1; }
	for f in $files; do
		h=$(sha256sum <"$f" | cut -c1-16)
		cp "$f" "$T/$h.text"
		echo "- $1 ($(basename "$f"))" >>"$T/$h.used"
	done
}
add "Go $(go env GOVERSION)" "$(go env GOROOT)"
for m in $({ go version -m /tmp/box-notices; go version -m /tmp/box-notices-mcp; go version -m internal/parts/helper.bin; } | awk '$1=="dep"{print $2"@"$3}' | sort -u); do
	add "$m" "$(go list -m -f '{{.Dir}}' "$m")"
done
{
	echo "# Third-party notices"
	echo
	echo "The built programs, box and box-mcp, contain these libraries, each under its own license. gVisor and containerd's server are separate programs and not part of box."
	for u in $(grep -c '' "$T"/*.used | sort -t: -k2,2nr -k1,1 | cut -d: -f1); do
		printf '\n## Used by\n'
		cat "$u"
		printf '\n~~~\n'
		cat "${u%.used}.text"
		printf '\n~~~\n'
	done
} >THIRD_PARTY_NOTICES.md
rm -r "${T:?}" /tmp/box-notices /tmp/box-notices-mcp
