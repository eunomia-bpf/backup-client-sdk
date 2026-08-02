#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 /absolute/path/to/akeep-api-v1.json" >&2
  exit 64
fi

source_file=$1
if [[ $source_file != /* || ! -f $source_file ]]; then
  echo "contract source must be an existing absolute file" >&2
  exit 64
fi

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
node -e '
const fs = require("node:fs");
const document = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const paths = Object.keys(document.paths ?? {});
if (document.openapi !== "3.1.0") throw new Error("expected OpenAPI 3.1.0");
if (document.info?.version !== "1.0.0") throw new Error("expected API version 1.0.0");
if (paths.length === 0 || paths.some((path) => !path.startsWith("/api/v1"))) {
  throw new Error("every path must be under /api/v1");
}
if (document["x-akeep-storage-provider"] !== "cloudflare-r2-standard") {
  throw new Error("managed storage provider must be Cloudflare R2 Standard");
}
' "$source_file"

cp "$source_file" "$repo_dir/contract/akeep-api-v1.json"
echo "Imported validated Akeep API 1.0.0 contract."
