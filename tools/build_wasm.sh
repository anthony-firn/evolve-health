#!/usr/bin/env bash
# Rebuild web/src/lib/argon2.wasm from crates/argon2-wasm, after the RFC 9106 vector test.
# Usage: tools/build_wasm.sh [output]   (default: web/src/lib/argon2.wasm)
#
# The output is reproducible, so anyone can check the committed module: only the Rust toolchain
# pinned in crates/argon2-wasm/rust-toolchain.toml is accepted, Cargo.lock is enforced, nothing
# post-processes the module (an optional wasm-opt pass would make it depend on the machine), and the
# paths of this machine are rewritten to fixed names, because panic messages embed source paths.
# CI runs this script and fails unless the committed module is byte-identical to its output.
set -euo pipefail
out="${1:-$(dirname "$0")/../web/src/lib/argon2.wasm}"
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
cd "$(dirname "$0")/../crates/argon2-wasm"
crate="$(pwd -P)"

pinned="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)"
for tool in "${RUSTC:-rustc}" cargo; do
  version="$("$tool" --version | cut -d' ' -f2)"
  if [ "$version" != "$pinned" ]; then
    echo "$tool is $version, not $pinned: build with rustup, which follows rust-toolchain.toml" >&2
    exit 1
  fi
done

target_dir="${CARGO_TARGET_DIR:-target}"
case "$target_dir" in /*) ;; *) target_dir="$crate/$target_dir" ;; esac
# rustc applies the last matching prefix, so the more specific ones come later.
flags=(
  "--remap-path-prefix=$(cd ../.. && pwd -P)=/evolve-health"
  "--remap-path-prefix=$target_dir=/target"
  "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
  "--remap-path-prefix=$("${RUSTC:-rustc}" --print sysroot)=/toolchain"
)
# Takes precedence over RUSTFLAGS and any rustflags in Cargo config, so those cannot change the build.
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")"
export CARGO_ENCODED_RUSTFLAGS

cargo test --release --locked --target-dir "$target_dir"
cargo build --release --locked --target wasm32-unknown-unknown --target-dir "$target_dir"
mkdir -p "$(dirname "$out")"
cp "$target_dir/wasm32-unknown-unknown/release/evolve_health_argon2.wasm" "$out"

if LC_ALL=C grep -a -o -E '(/home/|/Users/|/root/|/runner/|[A-Za-z]:\\)[[:print:]]*' "$out"; then
  echo "$out still holds a path of the build machine (above)" >&2
  exit 1
fi
echo "rustc $pinned, $(wc -c < "$out" | tr -d ' ') bytes"
sha256sum "$out"
