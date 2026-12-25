# Vendored sources

- `tweetnacl.c`, `tweetnacl.h` — TweetNaCl (public domain), fetched from
  <https://tweetnacl.cr.yp.to/20140427/> on 2026-12-25.
  Used only for Ed25519 signature verification in the freestanding Stub;
  `randombytes` is stubbed and never called by verification.

The vendored file is compact and freestanding; its version is pinned in the SBOM
and in this note. The project's own code is not derived from third-party code.
