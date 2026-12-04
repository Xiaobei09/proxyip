#!/usr/bin/env bash
# R2243 过渡兼容：R2243 之前创建的 workflow run 仍按 .github/scripts/ 调用。
# 数据面逻辑已迁到私有 tools/scripts/workspace_data.sh；本文件只做转发，
# 不含任何数据分支/seal/提交逻辑。待旧 run 排空后可删除。
set -euo pipefail
exec bash "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/tools/scripts/workspace_data.sh" "$@"
