# Repository instructions

This public repository owns the Rust Backup Client SDK only.

- Keep the generated OpenAPI modules private. Public callers use the
  handwritten `AkeepClient` surface.
- Never commit device tokens, pairing poll secrets, presigned URLs, signed
  headers, production object keys, private Control Plane source, or production
  data.
- `contract/akeep-api-v1.json` is an imported artifact. Its canonical source is
  the private `akeep-cloud` runtime schemas; do not hand-edit the snapshot.
- The SDK transfers already-encrypted opaque files. Archive creation,
  encryption keys, encryption, decryption, and restore behavior belong to the
  Backup Client.
- Run formatting, clippy, tests, docs, package contents, and codegen drift gates
  before publishing changes.
- Do not publish to crates.io or change external infrastructure without the
  repository owner's explicit approval.
