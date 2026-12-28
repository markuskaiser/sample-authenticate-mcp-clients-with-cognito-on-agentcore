#!/usr/bin/env bash
# Builds the AgentCore Runtime direct code deployment package of the MCP server in
# mcp-server/build.
#
# ARM64 Linux, Python 3.13, aarch64 manylinux wheels pinned in mcp-server/uv.lock. The modules
# of src (`main.py`, `rentals.py`) sit at the package root; the runtime starts `main.py` and
# expects the MCP endpoint on 0.0.0.0:8000/mcp. CDK uploads the directory with `AgentRuntimeArtifact.fromCodeAsset`
# (Runtime stack).
#
# Usage: npm run build:mcp-server   (or: bash mcp-server/scripts/package.sh)
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_dir="$(cd "${script_dir}/.." && pwd)"
build_dir="${project_dir}/build"

rm -rf "${build_dir}"
mkdir -p "${build_dir}"

uv export --project "${project_dir}" --frozen --no-dev --no-emit-project \
  --format requirements-txt -o "${build_dir}/requirements.txt" >/dev/null

uv pip install \
  --python-platform aarch64-manylinux2014 \
  --python-version 3.13 \
  --only-binary=:all: \
  --target "${build_dir}" \
  -r "${build_dir}/requirements.txt"

for script in "${build_dir}"/bin/*; do
  if [[ -f "${script}" ]] && head -n 1 "${script}" | grep -q '^#!.*python'; then
    sed -i.bak '1s|^#!.*$|#!/usr/bin/env python3|' "${script}"
    rm -f "${script}.bak"
  fi
done

cp "${project_dir}"/src/*.py "${build_dir}/"
find "${build_dir}" -type d -name "__pycache__" -prune -exec rm -rf {} +
rm -f "${build_dir}/requirements.txt"
du -sh "${build_dir}"
