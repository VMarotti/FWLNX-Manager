#!/bin/sh
# Costruisce l'RPM dai sorgenti di questa cartella (serve il pacchetto rpm-build). Risultato in ./dist
set -e
src="$(cd "$(dirname "$0")" && pwd)"
top="$(mktemp -d)"
trap 'rm -rf "$top"' EXIT
mkdir -p "$top/SOURCES/pafw-gui" "$src/dist"
cp -a "$src/." "$top/SOURCES/pafw-gui/"
rm -rf "$top/SOURCES/pafw-gui/dist"
rpmbuild -bb --define "_topdir $top" --target noarch "$src/pafw-gui.spec"
cp "$top"/RPMS/noarch/*.rpm "$src/dist/"
echo "RPM in $src/dist"
