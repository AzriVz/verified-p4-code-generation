#!/usr/bin/env bash
# Get BMv2 (simple_switch_grpc) on a machine without a BMv2 package, e.g. WSL2
# on a new Ubuntu: copy the binary and the exact libraries it was built with out
# of the p4lang/p4c Docker image into build/bmv2/. testbed/wsl/simple_switch_grpc
# then runs it with those libraries, in this machine's own network namespace
# (a container can't be used: Docker Desktop's network is separate from WSL's).
#
# Run as your normal user (needs Docker), then once with sudo:
#   testbed/wsl/setup_bmv2.sh
#   sudo ln -sf "$PWD/testbed/wsl/simple_switch_grpc" /usr/local/bin/simple_switch_grpc
set -euo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)"
OUT="$ROOT/build/bmv2"
IMAGE="${IMAGE:-p4lang/p4c:latest}"

rm -rf "$OUT"
mkdir -p "$OUT"
docker run --rm -v "$OUT":/out "$IMAGE" sh -c '
  set -e
  B=/usr/local/bin/simple_switch_grpc
  for f in $B $(ldd $B | awk "/=>/{print \$3} /ld-linux/{print \$1}"); do
    mkdir -p /out$(dirname $f)
    cp -L $f /out$f
  done
  chown -R '"$(id -u):$(id -g)"' /out'
"$ROOT/testbed/wsl/simple_switch_grpc" --version >/dev/null
echo "BMv2 $("$ROOT/testbed/wsl/simple_switch_grpc" --version) ready in $OUT"
