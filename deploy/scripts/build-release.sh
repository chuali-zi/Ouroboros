#!/usr/bin/env bash
set -euo pipefail

VERSION="${VERSION:-v4.0.0}"
TARGETS="${TARGETS:-linux/amd64 linux/arm64 darwin/arm64}"
OUT_DIR="${OUT_DIR:-dist/${VERSION}}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

mkdir -p "${OUT_DIR}"
OUT_DIR_ABS="$(cd "${OUT_DIR}" && pwd)"

BINARIES=(
  "ouroboros:./cmd/ouroboros"
  "ouroboros-bridge:./cmd/ouroboros-bridge"
  "ouroboros-edge:./cmd/ouroboros-edge"
  "ouroboros-forge:./cmd/ouroboros-forge"
  "ouroboros-sim:./cmd/ouroboros-sim"
)

built_files=()

echo "Building Ouroboros ${VERSION} static release binaries..."
echo "  Repo:    ${REPO_ROOT}"
echo "  Targets: ${TARGETS}"
echo "  Output:  ${OUT_DIR_ABS}"

for target in ${TARGETS}; do
  if [[ "${target}" != */* ]]; then
    echo "error: invalid target ${target:?} (expected <os>/<arch>)" >&2
    exit 1
  fi
  goos="${target%/*}"
  goarch="${target#*/}"
  ext=""
  if [[ "${goos}" == "windows" ]]; then
    ext=".exe"
  fi

  for spec in "${BINARIES[@]}"; do
    bin="${spec%%:*}"
    pkg="${spec#*:}"
    artifact="${bin}-${VERSION}-${goos}-${goarch}${ext}"
    out_path="${OUT_DIR_ABS}/${artifact}"
    echo "  -> ${artifact}"
    (
      cd "${REPO_ROOT}"
      CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
        go build -trimpath -buildvcs=false -ldflags="-s -w" \
        -o "${out_path}" "${pkg}"
    )
    built_files+=("${artifact}")
  done
done

if command -v sha256sum >/dev/null 2>&1; then
  hash_cmd=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  hash_cmd=(shasum -a 256)
else
  echo "error: neither sha256sum nor shasum found on PATH" >&2
  exit 1
fi

sorted_files=()
while IFS= read -r item; do
  [[ -n "${item}" ]] && sorted_files+=("${item}")
done < <(printf '%s\n' "${built_files[@]}" | LC_ALL=C sort)

(
  cd "${OUT_DIR_ABS}"
  "${hash_cmd[@]}" "${sorted_files[@]}" > SHA256SUMS.txt
)

echo "Generated ${#sorted_files[@]} binaries and ${OUT_DIR_ABS}/SHA256SUMS.txt"
