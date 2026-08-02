# Rust generator decision gate

Evaluated on 2026-08-01 against the real Akeep OpenAPI 3.1 artifact, including
the tagged single/multipart response, free-form signed headers, int64 byte
fields, path parameters, nullable fields, and declared errors.

## Candidate results

### OpenAPI Generator 7.24.0

The Rust `reqwest` generator compiled and produced correct `i64` fields after
the canonical OpenAPI schemas were fixed to declare byte and quota integers as
`int64`. It also generated the operation client and most Serde models used by
the SDK.

Its generated `CreateUploadResponse` is not usable as emitted: the `oneOf`
enum consumes `upload_mode` as an internal Serde tag while each nested branch
also requires the same field. Real single and multipart responses therefore
fail deserialization. Adding an explicit OpenAPI discriminator did not change
the output. The local E2E suite is the evidence for this rejection; compilation
alone did not reveal it.

### openapi-to-rust 0.12.0

Direct generation completed with 48 schemas and 14 operations. Its tagged
union and int64 fields were correct. The generated public error envelope,
however, retains complete headers, full raw response bytes, a body string, and
prints a body preview from `Display`. That violates Akeep's error-redaction
boundary for credentials and signed URLs.

## Selected approach

No candidate passed every ADR 0002 criterion. The repository therefore uses
the ADR's documented fallback:

- OpenAPI Generator 7.24.0 remains pinned for private operation modules and
  ordinary Serde wire models;
- the handwritten high-level transport bounds response bodies, preserves only
  stable error code/request ID/retry timing, and never retains a credential or
  URL in an error source;
- the one affected `CreateUploadResponse` wire union is a small private
  handwritten enum covered by real single and multipart JSON tests;
- generated symbols are not re-exported, so neither generator becomes the
  public SDK compatibility boundary.

Pinned versions:

```text
@openapitools/openapi-generator-cli 2.40.1
OpenAPI Generator                   7.24.0
openapi-to-rust                     0.12.0 (evaluated, rejected)
```

Generation command:

```bash
npx --yes @openapitools/openapi-generator-cli@2.40.1 generate \
  -i contract/akeep-api-v1.json \
  -g rust \
  -o <temporary-directory> \
  --additional-properties=library=reqwest,packageName=akeep-backup-client-sdk,packageVersion=0.1.0
```

`openapitools.json` pins the generator binary version. The repository script
copies only `src/apis` and `src/models`, formats them, and verifies a clean Git
diff. It intentionally discards generated package metadata and public exports.
