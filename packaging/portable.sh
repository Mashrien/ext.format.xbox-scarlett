#!/usr/bin/env bash
# Bundle a published binary with source attribution and its matching runtime notices.
set -euo pipefail
if (( $# != 4 )); then
    echo "Usage: $0 linux-x64|win-x64 PLUGIN_FILE OUTPUT_DIRECTORY DIRECTORY_WITH_LICENSE_NOTICES" >&2
    exit 2
fi
case "$1" in linux-x64|win-x64) ;; *) exit 2 ;; esac
rid=$1
plugin=$(realpath "$2")
out=$(realpath -m "$3")
notices=$(realpath "$4")
root=$(cd "$(dirname "$0")/.." && pwd)
name=ext.format.xbox-scarlett
version=$(sed -n 's/.*<Version>\([^<]*\)<\/Version>.*/\1/p' "$root/ext.format.xbox-scarlett.csproj")
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
install -m 644 "$plugin" "$work/$name.mnxp"
install -m 644 "$root"/{README.md,LICENSE,THIRD-PARTY.txt} "$notices"/{dotnet-LICENSE.txt,dotnet-ThirdPartyNotices.txt} "$work/"
(cd "$work" && zip -q -X "$name-$version-$rid.zip" "$name.mnxp" README.md LICENSE THIRD-PARTY.txt dotnet-{LICENSE,ThirdPartyNotices}.txt)
install -m 644 "$work/$name-$version-$rid.zip" "$out/"
