#!/bin/sh
# Read or increment the Debian revision in .release.
#   packaging/debian-release.sh         print the current revision (default 1)
#   packaging/debian-release.sh bump    write the next revision after a successful build
set -e

release_file=.release

current() {
	rel=1
	if [ -f "$release_file" ]; then
		rel=$(tr -d '[:space:]' < "$release_file")
		[ -n "$rel" ] || rel=1
	fi
	case "$rel" in
		*[!0-9]*|0*) echo "invalid release '$rel' in $release_file" >&2; exit 1 ;;
	esac
	printf '%s\n' "$rel"
}

case "${1:-}" in
	"")
		current
		;;
	bump)
		rel=$(current)
		printf '%s\n' "$((rel + 1))" > "$release_file"
		;;
	*)
		echo "usage: $0 [bump]" >&2
		exit 1
		;;
esac
