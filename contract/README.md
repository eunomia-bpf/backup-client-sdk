# Imported Control Plane contract

`akeep-api-v1.json` is a generated OpenAPI 3.1 snapshot. Its canonical source
is the private `akeep-cloud` repository's Hono/Zod runtime route schemas.

The snapshot is copied rather than linked so this public repository has no
source dependency on a sibling checkout or private GitHub access. Import
rejects a non-3.1 document, an API version other than `1.0.0`, an empty path
set, or any path outside `/api/v1`.

After import, regenerate the private wire client and run its drift gate:

```bash
./scripts/import-contract.sh /absolute/path/to/akeep-api-v1.json
./scripts/generate-client.sh
./scripts/verify-generated.sh
```

Do not put Control Plane source, credentials, fixtures containing private data,
or signed URLs in this directory.
