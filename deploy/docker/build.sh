#!/usr/bin/env bash
# Build the three images with the version of this commit (PKG-003, PKG-010).
#   deploy/docker/build.sh [tag-prefix]   default prefix: sipstack
# VERSION is the tag at HEAD (git describe), else devel+<commit>.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
P=${1:-sipstack}
COMMIT=$(git rev-parse --short=12 HEAD)
DATE=$(TZ=UTC0 git show -s --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd HEAD)
VERSION=${VERSION:-$(git describe --tags --exact-match 2>/dev/null || echo "devel+$COMMIT")}
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then VERSION="$VERSION-dirty"; fi
for t in vbgw vbgw-media sipproxy; do
  docker build -f deploy/docker/Dockerfile --target "$t" \
    --build-arg VERSION="$VERSION" --build-arg COMMIT="$COMMIT" --build-arg DATE="$DATE" \
    -t "$P-$t:${VERSION//+/-}" -t "$P-$t:latest" .
done
echo "built $P-{vbgw,vbgw-media,sipproxy}:${VERSION//+/-}"
