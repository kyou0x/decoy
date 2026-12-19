#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
# Install a pinned trivy release binary after verifying its sha256 against the
# release checksums. Avoids third-party setup actions in the security pipeline.
set -euo pipefail

version="${TRIVY_VERSION:?set TRIVY_VERSION}"
asset="trivy_${version}_Linux-64bit.tar.gz"
base="https://github.com/aquasecurity/trivy/releases/download/v${version}"
dir="$(mktemp -d)"

curl -fsSL --retry 5 --retry-all-errors -o "${dir}/${asset}" "${base}/${asset}"
curl -fsSL --retry 5 --retry-all-errors -o "${dir}/checksums.txt" "${base}/trivy_${version}_checksums.txt"
(cd "${dir}" && grep " ${asset}\$" checksums.txt | sha256sum --check --strict -)

tar -xzf "${dir}/${asset}" -C "${dir}" trivy
install -m 0755 "${dir}/trivy" "${RUNNER_TEMP:-/tmp}/trivy"
echo "${RUNNER_TEMP:-/tmp}" >> "${GITHUB_PATH:-/dev/null}"
"${RUNNER_TEMP:-/tmp}/trivy" --version
