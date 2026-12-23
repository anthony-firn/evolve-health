#!/usr/bin/env bash
# Rebuild web/src/lib/argon2.wasm (Argon2id and ML-KEM-1024) from crates/argon2-wasm, after its Rust tests.
# Usage: tools/build_wasm.sh [output]   (default: web/src/lib/argon2.wasm)
#
# The output is reproducible, so anyone can check the committed module: only the Rust toolchain
# pinned in crates/argon2-wasm/rust-toolchain.toml is accepted, Cargo.lock is enforced, the crates
# come from crates/argon2-wasm/vendor with no network access (--offline), nothing post-processes the
# module (an optional wasm-opt pass would make it depend on the machine), and the paths of this
# machine are rewritten to fixed names, because panic messages embed source paths.
# CI runs this script and fails unless the committed module is byte-identical to its output.
set -euo pipefail
out="${1:-$(dirname "$0")/../web/src/lib/argon2.wasm}"
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
cd "$(dirname "$0")/../crates/argon2-wasm"
crate="$(pwd -P)"

# Environment settings that would change the module (profile, incremental mode, compiler wrapper or
# linker) are refused rather than built with. The same settings in a Cargo config file are not detected.
for name in $(env | sed -n 's/^\([A-Za-z0-9_]*\)=.*/\1/p' | grep -E '^(CARGO_PROFILE_RELEASE_[A-Z0-9_]+|CARGO_INCREMENTAL|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|CARGO_BUILD_RUSTC(_WRAPPER|_WORKSPACE_WRAPPER)?|CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_LINKER)$' || true); do
  case "$name=${!name:-}" in *=|CARGO_INCREMENTAL=0) continue ;; esac
  echo "$name is set, which would change the module: unset it to build" >&2
  exit 1
done

pinned="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)"
for tool in "${RUSTC:-rustc}" cargo; do
  version="$("$tool" --version | cut -d' ' -f2)"
  if [ "$version" != "$pinned" ]; then
    echo "$tool is $version, not $pinned: build with rustup, which follows rust-toolchain.toml" >&2
    exit 1
  fi
done

root="$(cd ../.. && pwd -P)"
target_dir="${CARGO_TARGET_DIR:-target}"
case "$target_dir" in /*) ;; *) target_dir="$crate/$target_dir" ;; esac
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
sysroot="$("${RUSTC:-rustc}" --print sysroot)"
# rustc applies the last matching prefix, so the more specific ones come later.
# The vendored crates are crates.io's files unchanged (tools/check_vendor.py), so they keep the name a
# registry build gives them, under cargo's fixed directory for crates.io: the module stays byte-identical
# to the one built from the registry before the crates were vendored.
flags=(
  "--remap-path-prefix=$root=/evolve-health"
  "--remap-path-prefix=$crate/vendor=/cargo/registry/src/index.crates.io-1949cf8c6b5b557f"
  "--remap-path-prefix=$target_dir=/target"
  "--remap-path-prefix=$cargo_home=/cargo"
  "--remap-path-prefix=$sysroot=/toolchain"
)
# Takes precedence over RUSTFLAGS and every rustflags setting in Cargo config.
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")"
export CARGO_ENCODED_RUSTFLAGS

cargo test --release --locked --offline --target-dir "$target_dir"
cargo build --release --locked --offline --target wasm32-unknown-unknown --target-dir "$target_dir"
mkdir -p "$(dirname "$out")"
cp "$target_dir/wasm32-unknown-unknown/release/evolve_health_argon2.wasm" "$out"

if LC_ALL=C grep -a -o -E '(/home/|/Users/|/root/|/runner/|[A-Za-z]:\\)[[:print:]]*' "$out"; then
  echo "$out still holds a path of the build machine (above)" >&2
  exit 1
fi
# Also look for this machine's own directories, wherever they live (/opt, /srv, /Volumes...). A one-level
# one such as /src is skipped: it also occurs inside the fixed names (/cargo/registry/src/...).
for dir in "$root" "$target_dir" "$cargo_home" "$sysroot" "${HOME:-}"; do
  case "$dir" in /*/?*) ;; *) continue ;; esac
  if LC_ALL=C grep -a -q -F -e "${dir%/}/" "$out"; then
    echo "$out still holds $dir, a path of the build machine" >&2
    exit 1
  fi
done
echo "rustc $pinned, $(wc -c < "$out" | tr -d ' ') bytes"
if command -v sha256sum >/dev/null; then sha256sum "$out"; else shasum -a 256 "$out"; fi
