#!/bin/sh
# Installs box, gVisor and, if the server has no containerd 2.x, containerd. Run it again to update.
#   curl -fsSL https://github.com/DiegoFHG/box/releases/latest/download/install.sh | sudo sh
# The copy in a release installs exactly that release. release.sh fills in the next two lines.
VERSION=
SHA256=
set -eu

fail() { echo "box: $*" >&2; exit 1; }

# Everything is in a function, so that a download that breaks off halfway runs nothing.
main() {
	[ -n "$VERSION" ] || fail "this copy is not from a release. Get it from https://github.com/DiegoFHG/box/releases"
	[ "$(uname -s)" = Linux ] || fail "box only works on Linux"
	case "$(uname -m)" in x86_64 | amd64) ;; *) fail "box only works on x86-64 so far, and this is $(uname -m)" ;; esac
	[ "$(id -u)" = 0 ] || fail "run this as root, for example with sudo sh"

	dir=$(mktemp -d)
	trap 'rm -rf "$dir"' EXIT
	file=box-linux-amd64.tar.gz
	url=${BOX_DOWNLOAD:-https://github.com/DiegoFHG/box/releases/download/$VERSION}/$file
	echo "downloading box $VERSION"
	if command -v curl >/dev/null; then curl -fsSL -o "$dir/$file" "$url"
	elif command -v wget >/dev/null; then wget -qO "$dir/$file" "$url"
	else fail "needs curl or wget"; fi || fail "could not download $url"
	echo "$SHA256  $dir/$file" | sha256sum -c - >/dev/null 2>&1 || fail "the checksum of the download is wrong, so nothing was installed"

	tar -xzf "$dir/$file" -C "$dir" --no-same-owner
	mkdir -p /usr/local/bin /usr/local/share/doc/box
	for p in box box-mcp; do # renamed into place, so that a running one is not disturbed
		install -m 755 "$dir/box/$p" "/usr/local/bin/.$p.new"
		mv -f "/usr/local/bin/.$p.new" "/usr/local/bin/$p"
	done
	for p in README.md LICENSE THIRD_PARTY_NOTICES.md; do install -m 644 "$dir/box/$p" /usr/local/share/doc/box/; done

	/usr/local/bin/box setup || fail "box is installed, but something it needs is not. Solve what is said above, then run: sudo /usr/local/bin/box setup"
	box=box
	# Red Hat's sudo does not look in /usr/local/bin.
	if grep -Eqs '^Defaults[[:space:]]+secure_path' /etc/sudoers && ! grep -Es '^Defaults[[:space:]]+secure_path' /etc/sudoers | grep -q /usr/local/bin; then
		box=/usr/local/bin/box
		echo "sudo does not look in /usr/local/bin on this server, so type $box in full"
	fi
	echo
	echo "box $VERSION is ready. Try:"
	echo "  sudo $box run alpine:3.22 echo hello"
}

main
