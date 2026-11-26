#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
cd -- "$(dirname -- "$0")/.."

target=riscv64imac-unknown-none-elf
output=${1:-build/results}
mkdir -p -- "$output" build/elf
output=$(realpath -- "$output")
crrl_hash=ca032663238726938d4ca23189575167143599eb219b591270c0d268ca9259b0
archive=build/crrl-0.9.0.crate
if [[ ! -f "$archive" ]]; then
    shopt -s nullglob
    cached=("${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/crrl-0.9.0.crate)
    if (( ${#cached[@]} )); then
        cp -- "${cached[0]}" "$archive"
    else
        curl --fail --silent --show-error --location --retry 2 \
            https://static.crates.io/crates/crrl/crrl-0.9.0.crate -o "$archive.tmp"
        mv -- "$archive.tmp" "$archive"
    fi
    shopt -u nullglob
fi
printf '%s  %s\n' "$crrl_hash" "$archive" | sha256sum -c
stage=$(mktemp -d build/crrl-source.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
tar -xf "$archive" -C "$stage" --strip-components=1
patch --batch --fuzz=0 --directory="$stage" -p1 < patches/crrl-rv64.patch
rm -rf -- build/crrl
mv -- "$stage" build/crrl
trap - EXIT

cargo build --locked --release --manifest-path host/Cargo.toml --target-dir build/host-target
build_guest() {
    local name=$1 features=$2
    cargo build --locked --release --manifest-path guest/Cargo.toml \
        --target-dir build/guest-target --target "$target" --features "$features"
    cp -- "build/guest-target/$target/release/stemsig-solo-lock" "build/elf/$name"
}
build_gls() {
    local name=$1 features=$2
    build_guest "$name" "$features"
    if [[ "$name" != gls254-stock ]]; then
        build_guest "$name-probe" "$features,probe"
    fi
}
build_gls gls254-stock gls
build_gls gls254-zbc-mul zbc-mul
build_gls gls254-zbc-square zbc-square
build_gls gls254-zbc-fused zbc-fused
build_gls gls254-zbc-point point-vartime
build_gls gls254-zbc-glv rv64-glv
build_gls gls254-zbc-all point-vartime,rv64-glv
build_guest jq255e jq
build_guest ed25519 ed
build_guest secp256k1-schnorr bip340

build/host-target/release/stemsig-solo-bench build/elf "$output"
python3 scripts/elf.py build/elf "$output/elf.tsv"
python3 scripts/summary.py "$output/samples.tsv" "$output/summary.tsv"

{
    rustc -Vv
    cargo -V
    cc --version | sed -n '1p'
    python3 --version
    uname -srm
    awk -F ': ' '/^model name/ {print "CPU: " $2; exit}' /proc/cpuinfo
    printf 'guest_target=%s\n' "$target"
    printf 'RUSTFLAGS=%s\n' "${RUSTFLAGS:-}"
    printf 'CARGO_ENCODED_RUSTFLAGS=%q\n' "${CARGO_ENCODED_RUSTFLAGS:-}"
    printf 'CARGO_PROFILE_RELEASE_OPT_LEVEL=%s\n' "${CARGO_PROFILE_RELEASE_OPT_LEVEL:-}"
    printf 'crrl_0.9.0_crate_sha256=%s\n' "$crrl_hash"
} > "$output/toolchain.txt"
sha256sum guest/Cargo.{toml,lock} host/Cargo.{toml,lock} guest/src/*.rs host/src/*.rs \
    patches/*.patch rust-toolchain.toml scripts/*.sh scripts/*.py > "$output/source.sha256"
(
    cd -- "$output"
    sha256sum samples.tsv validation.tsv deployments.tsv summary.tsv elf.tsv toolchain.txt source.sha256 \
        > results.sha256
)
