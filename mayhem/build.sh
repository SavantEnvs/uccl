#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Everything lands in mayhem/build/ (gitignored by mayhem/.gitignore, so `git clean -ffdX` resets it).
OUT="$SRC/mayhem/build"
mkdir -p "$OUT/obj" "$OUT/tests"

# The fuzzed code: p2p's OOB TCP channel (util/epoll_server.cc, util/epoll_client.cc) and the
# header-only notification serde in util/common.h. They need only libibverbs *headers*
# (common.h includes <infiniband/verbs.h>); nothing here needs a GPU, an RDMA NIC or CUDA, so the
# GPU-only targets of p2p/Makefile are not built. Include paths match p2p/make/common.mk's tests.
INC=(-I"$SRC/p2p" -I"$SRC/p2p/util" -I"$SRC/include")
FUZZ_CXXFLAGS="-std=c++17 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"

# 1) The project sources, instrumented (sanitizers + coverage + DWARF 3).
$CXX $FUZZ_CXXFLAGS "${INC[@]}" -c "$SRC/p2p/util/epoll_server.cc" -o "$OUT/obj/epoll_server.o"
# UBSan `alignment` is relaxed on this one file only: EpollClient::event_loop looks up
# `events_.find(ev.data.u64)`, and struct epoll_event is packed on x86-64, so data.u64 sits at
# offset 4 and binding it to `const uint64_t&` is a misaligned reference on EVERY epoll event,
# whatever the input (harmless on x86). Left on, the target would halt on its first event.
# ASan and every other UBSan check stay on and halting.
$CXX $FUZZ_CXXFLAGS -fno-sanitize=alignment "${INC[@]}" -c "$SRC/p2p/util/epoll_client.cc" \
  -o "$OUT/obj/epoll_client.o"
$CXX -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/obj/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o"

# 2) Each harness twice: the libFuzzer target and the run-once standalone reproducer.
build_harness() {
  local name="$1"; shift
  $CXX $FUZZ_CXXFLAGS "${INC[@]}" -c "$SRC/mayhem/harnesses/$name.cc" -o "$OUT/obj/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/obj/$name.o" "$@" \
    "$OUT/obj/lsan_off.o" -lpthread -o "$OUT/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/obj/standalone_main.o" "$OUT/obj/$name.o" "$@" \
    "$OUT/obj/lsan_off.o" -lpthread -o "$OUT/$name-standalone"
}
build_harness fuzz_notify_serde
build_harness fuzz_epoll_server "$OUT/obj/epoll_server.o"
build_harness fuzz_epoll_client "$OUT/obj/epoll_client.o"

# 3) Upstream's own CPU-only unit tests (p2p/make/common.mk `test`, minus the GPU part), with the
#    project's normal flags and the same command lines as upstream's Makefile.
T="$OUT/tests"
( cd "$SRC/p2p"
  $CXX -std=c++17 -O2 $COVERAGE_FLAGS -I. -I./util -o "$T/test_notify_serde" tests/test_notify_serde.cc
  $CXX -std=c++17 -O2 $COVERAGE_FLAGS -I. -I./util -I../include -o "$T/test_epoll_server" \
    tests/test_epoll_server.cc util/epoll_server.cc -lpthread
  $CXX -std=c++17 -O2 $COVERAGE_FLAGS -I. -I./util -I../include -o "$T/test_epoll_client" \
    tests/test_epoll_client.cc util/epoll_client.cc -lpthread -Wl,--wrap=epoll_wait
  $CXX -std=c++17 -O2 $COVERAGE_FLAGS -o "$T/test_gpu_topology" ../include/util/gpu_topology_test.cc
  $CXX -std=c++17 -O2 $COVERAGE_FLAGS -I../include -o "$T/test_shm_ring" ../include/util/shm_ring_test.cc
)
