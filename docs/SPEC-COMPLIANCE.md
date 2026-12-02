# Verified Identity proof verification

The SDK supports the following contracts from
[`agentnameservice/ans-spec` at `f2373f164d562edcb239dd9cd1f77b45797da682`](https://github.com/agentnameservice/ans-spec/tree/f2373f164d562edcb239dd9cd1f77b45797da682).
This describes SDK contract and verification coverage, not certification of a
particular RA, DNS deployment, or transparency log.

| Requirement / surface | SDK behavior | Regression evidence |
| --- | --- | --- |
| ANS-0 did:web / did:key proofs | Sealed authoritative JWK/Multikey, Ed25519/P-256/RSA signatures, exact JCS input, common round, unique methods | `identities::tests` real-signature tests |
| ANS-0 current identity state | Separate historical proof and current badge, exact keysLogId/method binding, terminal revocation | `identities::tests` state and receipt tests; `verify_identity` public workflow example/tests |

## Supported identity workflow

1. Register or rotate through a V2 `AnsClient` to obtain the challenge round.
2. Prepare each eligible key's proof with the configured RA identifier. Sign the
   exposed bytes with the chosen local/KMS signer, then attach the signature.
3. Submit all proofs in one `verify_identity_control` request. The RA owns
   authoritative DID resolution, owner authorization, nonce consumption, and
   persistence. The SDK does not simulate those server responsibilities.
4. Link verified identities to owned agents through the management API.
5. Read the current identity badge from a configured trusted HTTPS TL. Fetch
   the proof event referenced by `keysLogId` from the identity audit. The verifier can observe authenticated entries in any order.
6. With both `identity` and `scitt` enabled, `observe_receipt` authenticates
   a saved or current receipt for the proof. The public receipt endpoint returns
   only the latest event. After a link or unlink, use a saved proof receipt or
   call `observe_trusted_entry` on the matching trusted HTTPS audit entry.
7. Call `verify_badge` with the current trusted badge. A valid historical proof
   alone never establishes current VERIFIED status. Revocation cannot be undone
   by later proof/link events or stale badges.

A missing sealed `raId` makes offline proof reconstruction incomplete. Header
JWKs never replace the sealed verification method. Additional method members are
preserved and checked when matching the current badge. LEI and ENS remain
recognized wire kinds, but their control-proof profiles are postponed in the
pinned spec and return unsupported when offline verification is attempted.

See [MIGRATING.md](../MIGRATING.md) for feature selection and trust requirements.
