#!/usr/bin/env bash
# Builds the ARM binaries in a container and packs dist/nb-termux.tar.gz.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

engine="${ENGINE:-podman}"
targets=(aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf)

# The cryptography library contains C and assembly, which clang can compile for ARM.
"$engine" build -q -t nbrs-build - <<'EOF'
FROM docker.io/library/rust:1-slim-bookworm
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends clang llvm >/dev/null && rm -rf /var/lib/apt/lists/*
EOF

"$engine" run --rm -v "$PWD:/w:z" -v nbrs-cargo:/usr/local/cargo -v nbrs-rustup:/usr/local/rustup \
  -e CC_aarch64_unknown_linux_musl=clang -e AR_aarch64_unknown_linux_musl=llvm-ar \
  -e CC_armv7_unknown_linux_musleabihf=clang -e AR_armv7_unknown_linux_musleabihf=llvm-ar \
  -w /w nbrs-build sh -ec "
    rustup -q target add ${targets[*]}
    cargo build --release --locked ${targets[*]/#/--target }"

rm -rf dist/nb-termux
mkdir -p dist/nb-termux
for bin in nb nb-daemon; do
  cp "target/aarch64-unknown-linux-musl/release/$bin" "dist/nb-termux/$bin-aarch64"
  cp "target/armv7-unknown-linux-musleabihf/release/$bin" "dist/nb-termux/$bin-armv7"
done
cp termux/install.sh termux/netbird-termux termux/nb-tun-check dist/nb-termux/
tar -C dist -czf dist/nb-termux.tar.gz nb-termux
ls -l dist/nb-termux.tar.gz
