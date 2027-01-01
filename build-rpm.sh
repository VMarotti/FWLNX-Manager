#!/bin/sh
# Costruisce l'RPM dai sorgenti di questa cartella (serve il pacchetto rpm-build). Risultato in ./dist
set -e
src="$(cd "$(dirname "$0")" && pwd)"
top="$(mktemp -d)"
trap 'rm -rf "$top"' EXIT
mkdir -p "$top/SOURCES/pafw-gui" "$src/dist"
cp -a "$src/." "$top/SOURCES/pafw-gui/"
rm -rf "$top/SOURCES/pafw-gui/dist"
# nome della macchina e orario di compilazione fissi: il pacchetto non dipende da chi lo costruisce
SOURCE_DATE_EPOCH="$(date -u -d 2027-01-01 +%s)" rpmbuild -bb --define "_topdir $top" --define "_buildhost localhost" \
  --define "use_source_date_epoch_as_buildtime 1" --define "clamp_mtime_to_source_date_epoch 1" --target noarch "$src/pafw-gui.spec"
cp "$top"/RPMS/noarch/*.rpm "$src/dist/"
echo "RPM in $src/dist"
