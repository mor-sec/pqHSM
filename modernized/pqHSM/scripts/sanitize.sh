#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 mor-sec <192092408+mor-sec@users.noreply.github.com>
#
# The workspace's Rust suites under a sanitizer (slice 5e; user, 2026-12-02: "Pinned nightly,
# sanitizer jobs only"). The nightly is the image's /opt/rust/nightly; std is rebuilt with the
# same flags (-Zbuild-std), or TSan reports races inside an uninstrumented std.
#   sh modernized/pqHSM/scripts/sanitize.sh address|thread
set -eu
san=${1:?usage: sanitize.sh address|thread}
case $san in address|thread) ;; *) echo "sanitize.sh: $san: address or thread" >&2; exit 2 ;; esac
cd "$(dirname "$0")/.."
export PATH=/opt/rust/nightly/bin:$PATH
export RUSTFLAGS="-Zsanitizer=$san -Cforce-frame-pointers=yes"
# halt_on_error: a report fails the job rather than scrolling past
[ $san = thread ] && export PQHSM_SANITIZER_THREAD=1  # crypto/tests/fork_init.rs skips itself
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1:suppressions=$PWD/scripts/tsan.supp"
rustc --version
# --target makes RUSTFLAGS skip build scripts and proc macros, which run on the host uninstrumented
# The three runs of `make test`: the workspace, then the two crates whose C-ABI suites need `ffi`
T="-Zbuild-std --target x86_64-unknown-linux-gnu --target-dir target-san-$san"
cargo test --locked --workspace --lib --tests $T
cargo test --locked -p pqhsm-selftest --features ffi --lib --tests $T
cargo test --locked -p pqhsm-token --features ffi --lib --tests $T
