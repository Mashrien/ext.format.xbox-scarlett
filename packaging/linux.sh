#!/usr/bin/env bash
# Package a tested linux-x64 build, using the system plugin path supported by MNXArchiver 2.1.3.
set -euo pipefail
if (( $# != 3 )); then
    echo "Usage: $0 PLUGIN_FILE OUTPUT_DIRECTORY DIRECTORY_WITH_LICENSE_NOTICES" >&2
    exit 2
fi
plugin=$(realpath "$1")
out=$(realpath -m "$2")
notices=$(realpath "$3")
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/.*<Version>\([^<]*\)<\/Version>.*/\1/p' "$root/ext.format.xbox-scarlett.csproj")
name=ext.format.xbox-scarlett
package=mnx-plugin-xbox-scarlett
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$out" "$work/deb/DEBIAN" "$work/rpm/"{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
mkdir -p "$work/content/usr/lib/mnxarchiver/plugins" "$work/content/usr/share/doc/$package"
install -m 755 "$plugin" "$work/content/usr/lib/mnxarchiver/plugins/$name.mnxp"
install -m 644 "$root"/{README.md,LICENSE,THIRD-PARTY.txt} "$notices"/{dotnet-LICENSE.txt,dotnet-ThirdPartyNotices.txt} "$work/content/usr/share/doc/$package/"
cp -a "$work/content/." "$work/deb/"
cat > "$work/deb/DEBIAN/control" <<CONTROL
Package: $package
Version: $version-1
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Mashrien <mashrien@users.noreply.github.com>
Depends: mnx-gui (>= 2.1.3), libc6 (>= 2.39), libgcc-s1, libssl3t64 (>= 3.0) | libssl3 (>= 3.0)
Homepage: https://github.com/Mashrien/ext.format.xbox-scarlett
Description: Xbox Scarlett archive format provider for MNXArchiver
 Browse RPF9, XVD and XVC content and build unsigned archives and NTFS disk images.
CONTROL
dpkg-deb --root-owner-group --build "$work/deb" "$out/${package}_${version}-1_amd64.deb"
tar -C "$work/content" -cf "$work/rpm/SOURCES/content.tar" .
cat > "$work/rpm/SPECS/plugin.spec" <<SPEC
Name: $package
Version: $version
Release: 1
Summary: Xbox Scarlett archive format provider for MNXArchiver
License: GPL-3.0-only
URL: https://github.com/Mashrien/ext.format.xbox-scarlett
Source0: content.tar
Requires: mnx-gui >= 2.1.3
Requires: glibc >= 2.39
Requires: openssl-libs >= 3
ExclusiveArch: x86_64
%global debug_package %{nil}
%global __spec_install_post %{nil}
%description
Browse RPF9, XVD and XVC content and build unsigned archives and NTFS disk images.
%install
mkdir -p %{buildroot}
tar xf %{SOURCE0} -C %{buildroot}
%files
/usr/lib/mnxarchiver/plugins/$name.mnxp
/usr/share/doc/$package/
SPEC
rpmbuild -bb --define "_topdir $work/rpm" "$work/rpm/SPECS/plugin.spec"
cp "$work/rpm/RPMS/x86_64/"*.rpm "$out/"
