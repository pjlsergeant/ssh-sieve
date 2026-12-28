#!/bin/sh
# Builds the release files into dist/. The same commit and Go version always
# give the same files. Needs GNU tar.
set -eu
cd "$(dirname "$0")"
rm -rf dist
mkdir dist
when=$(git log -1 --format=%ct)
for target in darwin/arm64 darwin/amd64 linux/arm64 linux/amd64; do
	name=ssh-sieve-${target%/*}-${target#*/}
	mkdir "dist/$name"
	CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} go build -trimpath -o "dist/$name/ssh-sieve" .
	cp LICENSE README.md "dist/$name/"
	tar -C dist --sort=name --mtime="@$when" --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX \
		-cf "dist/$name.tar" "$name"
	gzip -n "dist/$name.tar"
	rm -r "dist/$name"
done
cd dist
sha256sum -- *.tar.gz >SHA256SUMS
cat SHA256SUMS
