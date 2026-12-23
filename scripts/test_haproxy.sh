#!/usr/bin/env bash
# Run the block probe tests against a real HAProxy. Usage:
# test_haproxy.sh 2.8 (any tag of the official haproxy image)
set -euo pipefail
cd "$(dirname "$0")/.."
V="${1:?image tag, e.g. 2.8}"
mkdir -p tmp
export MSYS_NO_PATHCONV=1
docker run --rm -v "$PWD":/src -w /src -e CGO_ENABLED=0 \
  -v gocache:/root/.cache/go-build -v gomod:/go/pkg/mod \
  golang:1.26-alpine go test -c -tags haproxy -o tmp/blockproof.test ./internal/blockproof
docker run --rm --user root --entrypoint /t/blockproof.test \
  -v "$PWD/tmp":/t "haproxy:$V" -test.v -test.run TestHAProxy
