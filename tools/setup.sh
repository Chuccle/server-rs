#!/usr/bin/env bash
set -uo pipefail

[[ "$(uname -s)" == "Linux" ]] || exit 0
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 0

git submodule update --init --recursive >/dev/null 2>&1 || echo "setup: submodule update failed"

rev="$(git rev-parse HEAD:buildtools/flatbuffers 2>/dev/null)"
cache="${XDG_CACHE_HOME:-$HOME/.cache}/server-rs/flatc-${rev:0:12}"
if [[ ! -x "$cache/flatc" ]] && command -v cmake >/dev/null; then
    echo "setup: building flatc from buildtools/flatbuffers"
    cmake -S buildtools/flatbuffers -B "$cache-build" -DCMAKE_BUILD_TYPE=Release \
        -DFLATBUFFERS_BUILD_TESTS=OFF -DFLATBUFFERS_BUILD_FLATLIB=OFF -DFLATBUFFERS_BUILD_FLATHASH=OFF >/dev/null &&
    cmake --build "$cache-build" --target flatc -j"$(nproc)" >/dev/null 2>&1 &&
    mkdir -p "$cache" && cp "$cache-build/flatc" "$cache/" && rm -rf "$cache-build"
fi

if [[ -x "$cache/flatc" ]]; then
    if [[ -w /usr/local/bin ]]; then
        ln -sf "$cache/flatc" /usr/local/bin/flatc
    else
        echo "setup: add flatc to PATH:  export PATH=\"$cache:\$PATH\""
    fi
    echo "setup: $("$cache/flatc" --version)"
else
    echo "setup: no flatc (is cmake installed?); cargo build will fail in build.rs"
fi

command -v rustup >/dev/null && rustup target add x86_64-pc-windows-gnu >/dev/null 2>&1
exit 0
