#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_dir"
./scripts/generate-client.sh
git diff --exit-code -- contract/akeep-api-v1.json src/apis src/models
echo "Generated OpenAPI modules match the checked-in contract."
