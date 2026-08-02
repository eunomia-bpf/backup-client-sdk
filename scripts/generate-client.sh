#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
temporary_dir=$(mktemp -d /tmp/akeep-sdk-codegen.XXXXXX)
trap 'rm -rf "$temporary_dir"' EXIT

cd "$repo_dir"
npx --yes @openapitools/openapi-generator-cli@2.40.1 generate \
  -i "$repo_dir/contract/akeep-api-v1.json" \
  -g rust \
  -o "$temporary_dir" \
  --additional-properties=library=reqwest,packageName=akeep-backup-client-sdk,packageVersion=0.1.0

rm -rf "$repo_dir/src/apis" "$repo_dir/src/models"
cp -R "$temporary_dir/src/apis" "$repo_dir/src/apis"
cp -R "$temporary_dir/src/models" "$repo_dir/src/models"
cargo fmt --all
echo "Generated and formatted private OpenAPI modules."
