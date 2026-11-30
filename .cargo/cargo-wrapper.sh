#!/usr/bin/env bash
set -e

RUSTC="$1"
shift

CMD=("$RUSTC")

# Codex's sandbox cannot connect to the host sccache daemon.
if [[ -z "$NO_SCCACHE" && -z "$CODEX_THREAD_ID" ]] && command -v sccache >/dev/null 2>&1; then
	CMD=(sccache "$RUSTC")
fi

# Determine the target triple being built. Prefer an explicit `--target`/`-t`
# argument, then the cargo-provided target env vars; an unset target means the
# host. A substring test on the raw args is not enough: it silently injects
# host flags into any other cross target (e.g. aarch64-unknown-linux-gnu,
# x86_64-apple-darwin) and misfires when a path happens to contain "riscv".
HOST_TRIPLE="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')" || HOST_TRIPLE=""
TARGET_TRIPLE=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
	case "${args[i]}" in
		--target) TARGET_TRIPLE="${args[i + 1]}" ;;
		--target=*) TARGET_TRIPLE="${args[i]#--target=}" ;;
		-t) TARGET_TRIPLE="${args[i + 1]}" ;;
	esac
done
: "${TARGET_TRIPLE:=${RUSTC_TARGET:-${CARGO_BUILD_TARGET:-$HOST_TRIPLE}}}"

# Native-CPU codegen and the mold linker only apply when compiling for the
# host. Cross targets must receive neither: `target-cpu=native` emits host ISA
# features the target cannot execute, and mold is not a valid linker for every
# target (e.g. Mach-O). CI also strips target-cpu=native on host builds when
# CYGNUS_NATIVE is not explicitly enabled, even if RUSTFLAGS supplied it.
#
# Native codegen is opt-in in CI. Proc macros (e.g. wasm-bindgen's) are host
# dylibs loaded by rustc even when building for wasm. Caching those dylibs
# across CI runners with different microarchitectures makes rustc die with
# SIGILL when it loads an instruction the current runner does not implement.
# Keep CI builds on the portable baseline; developers can still opt in with
# CYGNUS_NATIVE=1.
#
# A global `RUSTFLAGS="-C target-cpu=native"` (e.g. from a direnv `.env`) is
# applied by cargo to *every* target, including cross targets, and cannot be
# removed by config -- cargo appends RUSTFLAGS to the rustc command line, so
# the offending flags are stripped from "$@" on host builds when native codegen
# is disabled, and on cross builds unconditionally.
#
# If `rustc -vV` fails, HOST_TRIPLE is empty and IS_HOST stays 0: every build
# then takes the cross-filtering path, so mold/target-cpu=native are silently
# omitted. That is the intended fail-safe -- never emit host flags blindly.
IS_HOST=0
if [[ -n "$HOST_TRIPLE" && "$TARGET_TRIPLE" == "$HOST_TRIPLE" ]]; then
	IS_HOST=1
fi

# Local checkouts keep native codegen by default; CI is portable unless the
# caller explicitly opts back in.
if [[ -n "${CI:-}" ]]; then
	USE_NATIVE="${CYGNUS_NATIVE:-0}"
else
	USE_NATIVE="${CYGNUS_NATIVE:-1}"
fi

# These flags must come *after* the passthrough args ("$@"), not before: when
# invoked through clippy-driver, $RUSTC is clippy-driver itself and the real
# rustc path is the first element of "$@" -- it must immediately follow, or
# clippy-driver misparses it as an input filename.
if ((IS_HOST)); then
	PASSTHROUGH=()
	if [[ "$USE_NATIVE" != "1" ]]; then
		while (($#)); do
			case "$1" in
				-C)
					if [[ "${2-}" == target-cpu=native ]]; then
						shift 2
						continue
					fi
					;;
				-Ctarget-cpu=native)
					shift
					continue
					;;
				--codegen)
					if [[ "${2-}" == target-cpu=native ]]; then
						shift 2
						continue
					fi
					;;
				--codegen=target-cpu=native)
					shift
					continue
					;;
			esac
			PASSTHROUGH+=("$1")
			shift
		done
	else
		PASSTHROUGH=("$@")
	fi
	TARGET_FLAGS=()
	if command -v mold >/dev/null 2>&1; then
		TARGET_FLAGS+=("-C" "link-arg=-fuse-ld=mold")
	fi
	if [[ "$USE_NATIVE" == "1" ]]; then
		TARGET_FLAGS+=("-C" "target-cpu=native")
	fi
	exec "${CMD[@]}" "${PASSTHROUGH[@]}" "${TARGET_FLAGS[@]}"
fi

# Cross target: always drop host-only codegen flags, regardless of
# CYGNUS_NATIVE, in split and joined rustc argument forms.
FILTERED=()
while (($#)); do
	case "$1" in
		-C)
			case "${2-}" in
				target-cpu=native | link-arg=-fuse-ld=mold)
					shift 2
					continue
					;;
			esac
			;;
		-Ctarget-cpu=native | -Clink-arg=-fuse-ld=mold | --codegen=target-cpu=native | --codegen=link-arg=-fuse-ld=mold)
			shift
			continue
			;;
		--codegen)
			case "${2-}" in
				target-cpu=native | link-arg=-fuse-ld=mold)
					shift 2
					continue
					;;
			esac
			;;
	esac
	FILTERED+=("$1")
	shift
done
exec "${CMD[@]}" "${FILTERED[@]}"
