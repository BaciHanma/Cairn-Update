#!/usr/bin/env bash
# ARTEX recon-tools builder.
#
# Cross-compiles the pinned recon CLI tools (subfinder, httpx, nuclei, ...) for one
# target Linux architecture. Mirrors build.sh's own pattern for the artex binary:
# pure Go, CGO_ENABLED=0, no QEMU needed at image-build time -- the Dockerfile only
# ever COPYs the finished binaries in. Do not `go install` these inside the
# Dockerfile itself; that would run under QEMU for the non-native arch and
# re-introduce the slowdown this split-build pattern exists to avoid.
#
# kxss is intentionally not in scripts/recon-tools-versions.txt: the only real
# install path (github.com/tomnomnom/hacks/kxss) sits inside tomnomnom's 50-tool
# "hacks" monorepo, which has zero git tags ever cut, so there is no reproducible
# version to pin, and no properly-versioned fork exists either.
#
# Usage:
#   ./scripts/build-recon-tools.sh <arch> [output-dir]
#   RECON_TARGET_ARCH=arm64 ./scripts/build-recon-tools.sh
#
# Environment variables:
#   RECON_TARGET_ARCH=amd64|arm64              Target GOARCH. Also accepted as $1.
#   RECON_OUTPUT_DIR=dist/recon-tools/<arch>   GOBIN; where binaries land. Also $2.
#   RECON_VERSIONS_FILE=scripts/recon-tools-versions.txt   Manifest to read.
#   RECON_GOSUMDB=sum.golang.org                Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./scripts/build-recon-tools.sh <arch> [output-dir]
  RECON_TARGET_ARCH=arm64 ./scripts/build-recon-tools.sh

Builds every module pinned in scripts/recon-tools-versions.txt for GOOS=linux,
GOARCH=<arch>, CGO_ENABLED=0, placing binaries (GOBIN) in <output-dir>
(default: dist/recon-tools/<arch>).

Options:
  --help     Show this help
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
esac

RECON_TARGET_ARCH="${RECON_TARGET_ARCH:-${1:-}}"
RECON_OUTPUT_DIR="${RECON_OUTPUT_DIR:-${2:-}}"
RECON_VERSIONS_FILE="${RECON_VERSIONS_FILE:-scripts/recon-tools-versions.txt}"
RECON_GOSUMDB="${RECON_GOSUMDB:-sum.golang.org}"

[ -n "$RECON_TARGET_ARCH" ] || { usage; die "arch is required (arg 1 or RECON_TARGET_ARCH)"; }
case "$RECON_TARGET_ARCH" in
  amd64|arm64) ;;
  *) die "Unsupported arch: $RECON_TARGET_ARCH (supported: amd64, arm64)" ;;
esac

RECON_OUTPUT_DIR="${RECON_OUTPUT_DIR:-dist/recon-tools/${RECON_TARGET_ARCH}}"

command -v go >/dev/null 2>&1 || die "Go not found (Go 1.26 or later is required)"
[ -f "$RECON_VERSIONS_FILE" ] || die "Versions manifest not found: $RECON_VERSIONS_FILE"

mkdir -p "$RECON_OUTPUT_DIR"
abs_output_dir="$(cd "$RECON_OUTPUT_DIR" && pwd)"

info "Building recon tools for linux/${RECON_TARGET_ARCH} -> ${abs_output_dir}"

count=0
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%%#*}" # strip trailing/whole-line comments
  line="$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  [ -n "$line" ] || continue

  info "go install ${line}"
  GOSUMDB="$RECON_GOSUMDB" \
  GOOS=linux \
  GOARCH="$RECON_TARGET_ARCH" \
  CGO_ENABLED=0 \
  GOBIN="$abs_output_dir" \
  go install "$line"
  count=$((count + 1))
done < "$RECON_VERSIONS_FILE"

[ "$count" -gt 0 ] || die "No modules read from $RECON_VERSIONS_FILE"

ok "Built ${count} recon tools in ${abs_output_dir}:"
ls -la "$abs_output_dir"
