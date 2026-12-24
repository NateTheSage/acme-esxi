#!/bin/sh
# Build acme-esxi's project page, which GitHub Pages serves at
# natethesage.github.io/acme-esxi (.github/workflows/site.yml).
#
#   site/build.sh <out dir> <version> [--prerelease]
#
# The page links straight to that release's downloads. With --prerelease it
# shows the pre-release notice; without, the current-release line.
# index.html marks the two versions' parts with <!-- prerelease --> and
# <!-- release --> comments.
set -eu

usage="usage: build.sh <out dir> <version> [--prerelease]"
out=${1:?$usage}
version=${2:?$usage}
version=${version#v}
pre=${3:-}
case $pre in
  ''|--prerelease) ;;
  *) echo "site: unknown option $pre" >&2; exit 1 ;;
esac
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' ||
  { echo "site: $version isn't a release version" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
if [ "$(cd "$out" && pwd)" = "$here" ]; then
  echo "site: build into another folder, not site/ itself" >&2
  exit 1
fi

cp "$here/style.css" "$here/mark.svg" "$here/social-preview.png" "$out/"

# Keep one version's parts, drop the other's and the marker comments.
if [ "$pre" = --prerelease ]; then drop=release; else drop=prerelease; fi
sed -e "/<!-- $drop -->/,/<!-- \/$drop -->/d" \
  -e '/<!-- \/\{0,1\}\(pre\)\{0,1\}release -->/d' \
  -e "s#@VERSION@#$version#g" \
  "$here/index.html" > "$out/index.html"

if grep -n '@[A-Z]*@\|release -->' "$out/index.html" >&2; then
  echo "site: index.html has parts left unfilled" >&2
  exit 1
fi
echo "site: $out is ready (version $version${pre:+, pre-release})"
