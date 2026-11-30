# cygnus-core

I/O-free core for
[MSC00FC](../proposals/proposals/00FC-self-certifying-identities.md) (room
version "Cygnus"): self-certifying server and user principals built from
pre-rotated Ed25519 link chains.

MSC00FC subsumes or absorbs these proposals:

- [MSC4342: Limiting the number of devices per user ID](https://github.com/matrix-org/matrix-spec-proposals/pull/4342)
- [MSC4256: RFC 9420 MLS mode Matrix](https://github.com/matrix-org/matrix-spec-proposals/pull/4256)

Related prior proposals:

- [MSC2787: Portable Identities](https://github.com/matrix-org/matrix-spec-proposals/pull/2787)
- [MSC1228: Removing MXIDs from events](https://github.com/matrix-org/matrix-spec-proposals/pull/1228)

Layering (see the spec sections in parentheses):

| Module      | Status | Contents                                                                                                  |
| ----------- | ------ | --------------------------------------------------------------------------------------------------------- |
| `principal` | done   | `~`/`@` identifiers (§2.6)                                                                                |
| `link`      | done   | link codec, digests, commitments, `verify_link` (§2)                                                      |
| `bootstrap` | done   | rotation key generation, commitment C₀, user/server genesis and successor builders (§4)                   |
| `cert`      | done   | master → self-signing → device certificate verification (§5.2.1)                                          |
| `envelope`  | done   | redaction, canonical signing bytes, hashes, event IDs, and device/custodian signatures (§4.3, §5.2.1, §9) |
| `bundle`    | done   | create/epoch/burn verification, Pass 0 resolution, tip bundles (§4, §6)                                   |
| `auth`      | active | epoch, custodian, device and relay authorization overlay (§5); state-before check 21 is external          |
| `seal`      | done   | server-seal cutover predicates and `authorize_seal` (§7)                                                  |

Conformance: Appendix A link vectors and Appendix C hashes/event IDs are
exercised by the Rust tests. Appendix B/C and DMLS reference models and fixtures
are vendored under `tests/vectors/` and `tools/reference_models/`;
`tools/reference_models/check.py` runs the upstream oracles. P1–P5 auth,
including the relay and retired-key scenarios, is covered. All 53 PDU checks are
covered (see [`docs/conformance.md`](docs/conformance.md)). See
[`docs/client-integration.md`](docs/client-integration.md) for the split between
core APIs, existing `cygnus-wasm` exports, and remaining SDK integration work.
The wasm crate exposes verification and client-side signing steps (identity
bootstrap response checks, device certificates, event signing, and user-chain
rotation). For identity and device operations it takes seeds from the caller
and never generates or stores long-term identity keys. Its DMLS exports
additionally generate MLS key-package secrets and retain group state in a
process-wide in-memory registry; callers are responsible for protecting those
secrets and for persisting or discarding the registry.
UniFFI bindings and a prototype CLI are planned.

Setup: `pre-commit install` and `git config --local include.path ../.gitconfig`.
