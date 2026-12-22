#!/bin/sh
# Build acme-esxi's page, which .github/workflows/site.yml puts on GitHub Pages.
#   sh site/build.sh <out dir> [site url]
set -eu
out=${1:?usage: build.sh <out dir> [site url]}
url=${2:-https://natethesage.github.io/acme-esxi}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
for f in style.css copy.js icon.svg pattern.svg social-preview.png \
  barlow-500.woff2 barlow-700.woff2 Barlow-OFL.txt; do
  cp "$here/$f" "$out/$f"
done
sed "s#@URL@#${url%/}#g" "$here/index.html" > "$out/index.html"
