# Migrating from 0.1 to 0.2

ANS-6 verification introduces breaking model and configuration changes. The
workspace uses linked release versions, so these changes require a minor release
while the SDK is below 1.0.

## Configure badge trust explicitly

`AnsVerifier::new` now takes trusted TL domains:

```rust,no_run
use ans_verify::AnsVerifier;

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let verifier = AnsVerifier::new(["transparency.ans.godaddy.com"]).await?;
# Ok(())
# }
```

For custom configuration, call `.trusted_ra_domains(...)` on `AnsVerifier`,
`ServerVerifier`, or `ClientVerifier` builders. Missing or empty allowlists fail
at build time. Choose hosts through deployment configuration; never copy the
trust list from the DNS records being verified.

Badge URLs must use HTTPS, and the HTTP TL client does not follow redirects.
HTTPS on a nondefault port remains supported when the host is trusted. A verifier
configured with `ScittTierPolicy::RequireScitt` and trusted signing keys can be
built without a badge-host allowlist.

## Handle optional event attestations

These existing public fields are now `Option` values because valid revocation
events and server-only registrations can omit them:

| Field | Migration |
| --- | --- |
| `AgentEvent::expires_at` | Handle absent event expiry |
| `Attestations::domain_validation` | Handle events without domain validation |
| `Attestations::identity_cert` | Handle registrations without a legacy identity certificate |
| `Attestations::server_cert` | Handle events without a legacy server certificate |

For certificate matching, prefer `Badge::identity_cert_fingerprints()` and
`Badge::server_cert_fingerprints()`. They handle V1 singular attestations and V2
rotation arrays. Missing certificate evidence never authorizes a peer.

`CertType` and `EventType` now preserve unfamiliar informational labels with
`Other(String)` and no longer implement `Copy`. Clone when ownership is needed.
Certificate-type labels are metadata; authentication compares fingerprints in
the appropriate server or identity array.

Badges can deserialize the defined `BadgeStatus::Unknown` value. Verification
routes it through failure policy; it is never a successful status. Status tokens
continue rejecting `UNKNOWN`, and unrecognized status strings remain errors.

## Use the full caller verification API

Authenticate requests with `verify_caller` or `verify_caller_with_content`.
`verify_proof`, `VerifyProofOptions`, and `ProofResult` are now available only
with the `test-support` feature. The possession-only utility cannot establish
ANS identity and commits replay state without that binding.

Remove `require_content_binding` fields and calls to
`with_required_content_binding()`. Content binding is unconditional, including
empty content. For received bodies, prefer `verify_caller_with_content` so
hashing happens after identity verification.

`PopError::new` and `PopError::with_source` are public so custom replay backends
and content callbacks can report failures. Use
`PopErrorKind::ReplayCacheUnavailable` for replay-service timeouts or transport
errors; verification fails closed and preserves the underlying error.

Verified artifact caches now bind entries to the complete signing-key
configuration, including TL names. Sharing a cache across configurations does
not share their trust decisions. Root-key refresh remains additive; cache
scoping does not introduce an in-band key-retirement protocol.

## Match cache retention to failure policy

When a badge cache is configured with `FailOpenWithCache`, builders require its
effective `hard_ttl` to be at least `max_staleness`. Set both values deliberately:

```rust
use ans_verify::CacheConfig;
use std::time::Duration;

let mut cache = CacheConfig::default();
cache.hard_ttl = Duration::from_secs(3600);
```

`BadgeCache::config()` exposes the effective configuration. Capacity eviction can
still remove entries sooner; `max_staleness` is an acceptance limit, not a
retention guarantee.

HTTP 429 and interrupted response bodies now use outage handling. HTTP 401/403,
404, and complete but malformed responses remain determinate failures and cannot
enable stale-cache fallback.

# Migrating from 0.2 to 0.3

## Timestamps

Public timestamp fields now use `jiff::Timestamp`. RFC 3339 JSON timestamps retain their wire format. Use `as_second()` to read Unix seconds.

## Caller badge versions

Caller badge lookup prefers an exact version, then a legacy versionless record.
A malformed version invalidates the record. If the host publishes only other numbered versions, the verifier returns `VersionNotPublished`. Reject this caller.

## ANS names and CSR validation

`Fqdn::new` and deserialization reject IP literals, single-label hosts, multiple
trailing dots, and names longer than 253 bytes. One trailing root dot is
normalized. `Version::parse` rejects signed and leading-zero components.
Previously accepted invalid values must be corrected at their source.

CSR host errors arise at this shared boundary. The obsolete
`CsrError::HostTooLong`, `HostIsIpLiteral`, `HostNotFullyQualified`, and
`InvalidName` variants are removed. CSR SANs are constructed directly from the
validated host and version.

Server verification classifies IP addresses and valid single-label destinations as
`NotAnsAgent` without DNS lookup. Prefetch reports DNS not found for these hosts.
Malformed names return a parse error. Client verification rejects identity
certificates that name an ineligible host.

## V2 management

`AgentRegistrationRequest.identity_csr_pem` is `Option<String>` so a V2
server-only registration omits `identityCsrPEM`. Existing `new(...)` calls retain
an explicitly supplied CSR as `Some`, including an empty string. Use
`without_identity(...)` for intentional omission; direct field assignments must
wrap their value in `Some`. Servers decide which registration modes they support.
V1 request routing and existing CSR APIs are unchanged.

Response models preserve endpoint `metaDataHash`, badge `metadataHashes`, and
`DEPRECATED` lifecycle status. Use `ApiVersion::V2` for `list_agents`. Both V1 and V2 support server-certificate renewal. Listing limits are 1–100; status filters are repeated
query parameters and cursors are opaque. Renewal constructors select exactly
one CSR or BYOC certificate source. Cancellation accepts empty 204 responses.

## Verified Identity APIs

Use `ApiVersion::V2` for all eight identity-management operations. Listing limits
are 1–100. Proof batches contain 1–16 entries; link batches contain 1–256 agents.
Unlinking accepts empty 204 responses.

The independent `IdentityLogClient` trait provides six TL reads without changing
existing custom `TransparencyLogClient` implementations. TL limits are 1–200,
with a default of 50. Identity receipt 503 responses return
`TlogError::CheckpointPending` and retain numeric `Retry-After`.
`MockIdentityLogClient` is available with `test-support` for all six reads.

Agent badge `identities` preserves omission separately from an empty list, and
`identities_unavailable` preserves the TL's failure marker. An unavailable join
must not be treated as no visible identities.

Call `prepare_proof` with your trusted RA identifier and the chosen method's
`kid`, sign `signing_bytes()` through your local/KMS signer, then call `finish`
with the raw JOSE signature. ES256 uses P1363, not DER. The RA's served payload
is preserved verbatim. Submit each distinct key's proof in one
`VerifyIdentityControlRequest`; private keys remain with the signer.

Management paths take `Uuid` identifiers. Agent badges expose the optional join
as `identity_links`, including the full `identities_total` count. Unknown profile
values are preserved. A malformed join sets `identities_unavailable`.
Identity JSON reads rely on the configured trusted HTTPS log. Proof preparation
returns `InvalidIdentityChallenge` for a bad RA challenge and signs the original
served payload segment. Supply only public JWK key parameters when a hint is required.

## DNSSEC-authenticated DANE

Custom `DnsResolver::lookup_tlsa` implementations must authenticate the TLSA owner,
each alias hop and the returned RRset with DNSSEC. Return only secure records.

DANE binds TLSA records to the queried service name and requires every CNAME hop
and the terminal TLSA record set to be DNSSEC-secure. Unrelated signed answers,
unsigned records, and unproven aliases are ignored with `ValidateIfPresent`
and cannot satisfy `Required`.

## SCITT transport

SCITT HTTP clients require HTTPS and reject redirects, including root-key
fetches. Configure the final trusted TL URL.

## Canonical SCITT receipts

Receipt payloads must already be RFC 8785 canonical JSON. Verification checks
the original COSE signature before issuer and canonical-form checks. Producers
must canonicalize before signing.

## Regular SCITT artifact policy

Regular SCITT verification requires both artifacts. `RequireScitt` rejects an
incomplete pair. Fallback policies verify any supplied evidence before
consulting the badge and bind it to the same registration. Invalid evidence
always rejects. Method B's explicit receipt waiver is unchanged.

## Outgoing SCITT headers

`ScittHeaderSupplier::current_headers()` is cache-only. Call
`initialize().await?` during startup, then retain `start_auto_refresh()`'s handle.
`with_init_timeout()` bounds explicit startup initialization. Each verified artifact becomes
available independently. A pending receipt uses the short refresh interval even
when the cached token has a long remaining lifetime.

## Identity proof verification

Current identity badges contain verification methods, not operator JWS proofs.
Enable `identity` for operator proof verification. The public receipt endpoint
serves the latest event. With `scitt` also enabled, pass a receipt covering the
proof at `keysLogId` to `IdentityVerifier::observe_receipt`. After a later event,
use a saved proof receipt or pass the matching trusted HTTPS audit entry to
`observe_trusted_entry`.

`verify_badge` binds historical proofs to current VERIFIED status and the exact
method set. Missing sealed `raId` returns incomplete evidence. Never derive the
expected RA from an untrusted proof. Observed revocation remains terminal.
These APIs do not prove audit completeness or checkpoint consistency, and a
historical proof alone does not attest current status.

The `verify_identity` example demonstrates the public fetch/verify workflow,
including a historical proof behind a current link event. LEI and ENS proof
profiles remain postponed by the merged specification.
