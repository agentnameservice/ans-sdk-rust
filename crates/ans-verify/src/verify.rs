//! Verification logic for ANS trust verification.
//!
//! This module provides:
//! - `ServerVerifier`: For clients verifying servers
//! - `ClientVerifier`: For servers verifying mTLS clients
//! - `AnsVerifier`: High-level facade combining both

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;

use crate::cache::{BadgeCache, CacheConfig, CacheKey};
use crate::dane::{DanePolicy, DaneVerificationResult, verify_dane_cert};
use crate::dns::{
    BadgeRecord, DnsLookupResult, DnsResolver, DnsResolverConfig, HickoryDnsResolver,
};
use crate::error::{AnsError, AnsResult, DaneError, DnsError, TlogError, VerificationError};
use crate::tlog::{HttpTransparencyLogClient, TransparencyLogClient};
use ans_types::{AnsName, Badge, BadgeStatus, CertFingerprint, CryptoError, Fqdn, Version};

/// Parsed certificate data: (Common Name, DNS SANs, URI SANs, `SubjectPublicKeyInfo` DER).
type ParsedCertData = (Option<String>, Vec<String>, Vec<String>, Vec<u8>);

/// Extracted identity information from a certificate.
///
/// This struct holds the relevant identity information extracted from
/// an X.509 certificate for ANS verification purposes.
///
/// In production, construct via [`CertIdentity::from_der`]. The [`CertIdentity::new`]
/// and [`CertIdentity::from_fingerprint_and_cn`] constructors are also public
/// for programmatic use and testing.
#[derive(Debug, Clone)]
pub struct CertIdentity {
    /// Common Name (CN) from the certificate subject.
    pub(crate) common_name: Option<String>,
    /// DNS Subject Alternative Names.
    pub(crate) dns_sans: Vec<String>,
    /// URI Subject Alternative Names.
    pub(crate) uri_sans: Vec<String>,
    /// Certificate fingerprint.
    pub(crate) fingerprint: CertFingerprint,
    /// Full certificate DER, when the identity was built from one.
    ///
    /// Lets DANE evaluate TLSA records by their own selector and matching
    /// type (RFC 6698) instead of assuming `3 0 1`. `None` for identities
    /// built from a bare fingerprint, which then keep the fingerprint-only
    /// comparison.
    pub(crate) raw_der: Option<Vec<u8>>,
    /// `SubjectPublicKeyInfo` DER (RFC 5280 §4.1.2.7), when known.
    ///
    /// The association data for TLSA selector 1, which survives certificate
    /// renewal when the key pair is retained (RFC 7671 §5.1).
    pub(crate) spki_der: Option<Vec<u8>>,
}

impl CertIdentity {
    /// Returns the Common Name (CN) from the certificate subject.
    pub fn common_name(&self) -> Option<&str> {
        self.common_name.as_deref()
    }

    /// Returns the DNS Subject Alternative Names.
    pub fn dns_sans(&self) -> &[String] {
        &self.dns_sans
    }

    /// Returns the URI Subject Alternative Names.
    pub fn uri_sans(&self) -> &[String] {
        &self.uri_sans
    }

    /// Returns the certificate fingerprint.
    pub fn fingerprint(&self) -> &CertFingerprint {
        &self.fingerprint
    }

    /// Create a new `CertIdentity` from components.
    ///
    /// Use this when you've already extracted the certificate information
    /// using your TLS library (e.g., rustls, native-tls, openssl).
    /// If you have DER-encoded bytes, prefer [`CertIdentity::from_der`].
    pub fn new(
        common_name: Option<String>,
        dns_sans: Vec<String>,
        uri_sans: Vec<String>,
        fingerprint: CertFingerprint,
    ) -> Self {
        Self {
            common_name,
            dns_sans,
            uri_sans,
            fingerprint,
            raw_der: None,
            spki_der: None,
        }
    }

    /// Create from DER-encoded certificate bytes.
    ///
    /// Computes the SHA-256 fingerprint and extracts the Subject CN and
    /// Subject Alternative Names (DNS, URI) using x509-parser.
    pub fn from_der(der: &[u8]) -> Result<Self, CryptoError> {
        let fingerprint = CertFingerprint::from_der(der);
        let (common_name, dns_sans, uri_sans, spki_der) = Self::parse_cert_der(der)?;

        Ok(Self {
            common_name,
            dns_sans,
            uri_sans,
            fingerprint,
            raw_der: Some(der.to_vec()),
            spki_der: Some(spki_der),
        })
    }

    /// Create from fingerprint and CN only.
    ///
    /// Sets `dns_sans` to `[cn]` and `uri_sans` to empty.
    /// If you have DER-encoded bytes, prefer [`CertIdentity::from_der`].
    pub fn from_fingerprint_and_cn(fingerprint: CertFingerprint, cn: String) -> Self {
        Self {
            common_name: Some(cn.clone()),
            dns_sans: vec![cn],
            uri_sans: vec![],
            fingerprint,
            raw_der: None,
            spki_der: None,
        }
    }

    /// The full certificate DER, if this identity was built from one.
    pub fn raw_der(&self) -> Option<&[u8]> {
        self.raw_der.as_deref()
    }

    /// The certificate's `SubjectPublicKeyInfo` DER, if this identity was
    /// built from a DER certificate.
    pub fn spki_der(&self) -> Option<&[u8]> {
        self.spki_der.as_deref()
    }

    /// Parse DER certificate to extract CN and SANs using x509-parser.
    fn parse_cert_der(der: &[u8]) -> Result<ParsedCertData, CryptoError> {
        use x509_parser::prelude::*;

        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|e| CryptoError::ParseFailed(format!("X.509 parse error: {e}")))?;

        // Extract Subject CN
        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(String::from);

        // Extract SANs from the SubjectAlternativeName extension
        let mut dns_sans = Vec::new();
        let mut uri_sans = Vec::new();

        if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
            for name in &san_ext.value.general_names {
                match name {
                    GeneralName::DNSName(dns) => dns_sans.push((*dns).to_string()),
                    GeneralName::URI(uri) => uri_sans.push((*uri).to_string()),
                    _ => {}
                }
            }
        }

        // Raw SubjectPublicKeyInfo DER — the TLSA selector-1 association
        // data. x509-parser keeps the unparsed slice alongside the parsed
        // structure precisely so callers can hash it.
        let spki_der = cert.tbs_certificate.subject_pki.raw.to_vec();

        Ok((cn, dns_sans, uri_sans, spki_der))
    }

    /// Get the FQDN from the certificate.
    ///
    /// Prefers DNS SAN over CN, following RFC 6125 recommendations.
    pub fn fqdn(&self) -> Option<&str> {
        self.dns_sans
            .first()
            .map(std::string::String::as_str)
            .or(self.common_name.as_deref())
    }

    /// Get the ANS name from URI SANs.
    pub fn ans_name(&self) -> Option<AnsName> {
        self.uri_sans
            .iter()
            .filter(|uri| uri.starts_with("ans://"))
            .find_map(|uri| AnsName::parse(uri).ok())
    }

    /// Extract version from ANS name in URI SAN.
    pub fn version(&self) -> Option<Version> {
        self.ans_name().map(|name| name.version().clone())
    }
}

/// Result of a verification operation.
#[derive(Debug)]
#[non_exhaustive]
pub enum VerificationOutcome {
    /// Verification passed.
    Verified {
        /// The verified badge.
        badge: Badge,
        /// The fingerprint that matched.
        matched_fingerprint: CertFingerprint,
    },

    /// Not an ANS agent (no badge DNS record found).
    NotAnsAgent {
        /// The FQDN that was looked up.
        fqdn: String,
    },

    /// The host has badge records but none for the caller's certificate version.
    VersionNotPublished {
        /// Host named by the peer.
        fqdn: String,
        /// Version from the peer's identity certificate.
        version: Version,
    },

    /// Badge status is invalid for connections.
    InvalidStatus {
        /// The invalid status.
        status: BadgeStatus,
        /// The badge with invalid status.
        badge: Badge,
    },

    /// Certificate fingerprint does not match badge.
    FingerprintMismatch {
        /// Expected fingerprint from badge.
        expected: String,
        /// Actual fingerprint from certificate.
        actual: String,
        /// The badge that didn't match.
        badge: Badge,
    },

    /// Hostname does not match badge.
    HostnameMismatch {
        /// The host the verification is anchored to. For server verification
        /// this is the host the caller dialed (ANS-6 §5.1); for client
        /// verification it is the badge's `agent.host`.
        expected: String,
        /// The hostname that failed the comparison (badge `agent.host` or
        /// certificate host).
        actual: String,
        /// The badge that didn't match.
        badge: Badge,
    },

    /// ANS name does not match badge (mTLS client verification).
    AnsNameMismatch {
        /// Expected ANS name from badge.
        expected: String,
        /// Actual ANS name from certificate.
        actual: String,
        /// The badge that didn't match.
        badge: Badge,
    },

    /// Verification failed due to a DNS error.
    DnsError(DnsError),

    /// Verification failed due to a transparency log error.
    TlogError(TlogError),

    /// Verification failed due to a certificate error.
    CertError(CryptoError),

    /// Verification failed due to a parse error.
    ParseError(ans_types::ParseError),

    /// Verification failed due to a DANE/TLSA error.
    DaneError(DaneError),

    /// Verification succeeded via SCITT receipt + status token (offline).
    ///
    /// This variant indicates the highest-assurance verification path: the
    /// agent's identity was verified via cryptographic proofs without any
    /// DNS or transparency log queries.
    #[cfg(feature = "scitt")]
    ScittVerified {
        /// The verified status token payload.
        status_token: crate::scitt::VerifiedStatusToken,
        /// The verification tier achieved.
        tier: ans_types::VerificationTier,
        /// The fingerprint that matched.
        matched_fingerprint: CertFingerprint,
        /// The badge, if badge verification was also performed.
        badge: Option<Badge>,
    },

    /// SCITT verification failed (cryptographic or structural error).
    #[cfg(feature = "scitt")]
    ScittError(crate::scitt::ScittError),
}

impl VerificationOutcome {
    fn server_host_error(error: ans_types::ParseError) -> Self {
        match error {
            ans_types::ParseError::NotAgentHost(fqdn) => Self::NotAnsAgent { fqdn },
            other => Self::ParseError(other),
        }
    }

    /// Check if verification was successful.
    pub fn is_success(&self) -> bool {
        match self {
            Self::Verified { .. } => true,
            #[cfg(feature = "scitt")]
            Self::ScittVerified { .. } => true,
            _ => false,
        }
    }

    /// Check if the agent is in a terminal status (revoked, expired, etc.).
    ///
    /// Returns `true` for both badge-detected terminal status
    /// ([`Self::InvalidStatus`]) and SCITT-detected terminal status
    /// (`ScittError::TerminalStatus` / `ScittError::AgentTerminal`).
    /// Callers should use this instead of pattern-matching individual
    /// variants.
    pub fn is_terminal_status(&self) -> bool {
        match self {
            Self::InvalidStatus { status, .. } => status.should_reject(),
            #[cfg(feature = "scitt")]
            Self::ScittError(e) => e.is_terminal_status(),
            _ => false,
        }
    }

    /// Check if the agent is not registered with ANS.
    pub fn is_not_ans_agent(&self) -> bool {
        matches!(self, Self::NotAnsAgent { .. })
    }

    /// Get the badge if verification succeeded or partially completed.
    pub fn badge(&self) -> Option<&Badge> {
        match self {
            Self::Verified { badge, .. }
            | Self::InvalidStatus { badge, .. }
            | Self::FingerprintMismatch { badge, .. }
            | Self::HostnameMismatch { badge, .. }
            | Self::AnsNameMismatch { badge, .. } => Some(badge),
            #[cfg(feature = "scitt")]
            Self::ScittVerified {
                badge: Some(badge), ..
            } => Some(badge),
            _ => None,
        }
    }

    /// Convert to a `Result`, returning the [`Badge`] on success.
    ///
    /// For badge-based verification, this is the natural accessor. For
    /// SCITT-verified outcomes that may not carry a badge, prefer
    /// [`into_scitt_result`](Self::into_scitt_result) which returns
    /// `Option<Badge>` on success.
    ///
    /// When the `scitt` feature is enabled:
    /// - `ScittVerified` with a badge → `Ok(badge)`
    /// - `ScittVerified` without a badge → `Err(Configuration)` (use
    ///   `into_scitt_result()` instead)
    /// - `ScittError` → `Err(Scitt(..))`
    pub fn into_result(self) -> AnsResult<Badge> {
        match self {
            Self::Verified { badge, .. } => Ok(badge),
            Self::NotAnsAgent { fqdn } => Err(AnsError::Dns(DnsError::NotFound { fqdn })),
            Self::VersionNotPublished { fqdn, version } => Err(AnsError::Verification(
                VerificationError::VersionNotPublished { fqdn, version },
            )),
            Self::InvalidStatus { status, .. } => {
                Err(AnsError::Verification(VerificationError::InvalidStatus {
                    status,
                }))
            }
            Self::FingerprintMismatch {
                expected, actual, ..
            } => Err(AnsError::Verification(
                VerificationError::FingerprintMismatch { expected, actual },
            )),
            Self::HostnameMismatch {
                expected, actual, ..
            } => Err(AnsError::Verification(
                VerificationError::HostnameMismatch { expected, actual },
            )),
            Self::AnsNameMismatch {
                expected, actual, ..
            } => Err(AnsError::Verification(VerificationError::AnsNameMismatch {
                expected,
                actual,
            })),
            Self::DnsError(e) => Err(AnsError::Dns(e)),
            Self::TlogError(e) => Err(AnsError::TransparencyLog(e)),
            Self::CertError(e) => Err(AnsError::Certificate(e)),
            Self::ParseError(e) => Err(AnsError::Parse(e)),
            Self::DaneError(e) => Err(AnsError::Verification(
                VerificationError::DaneVerificationFailed(e),
            )),
            #[cfg(feature = "scitt")]
            Self::ScittVerified { badge: Some(b), .. } => Ok(b),
            #[cfg(feature = "scitt")]
            Self::ScittVerified { badge: None, .. } => Err(AnsError::Verification(
                VerificationError::Configuration(
                    "SCITT verification succeeded without badge; use into_scitt_result() for SCITT-aware callers".to_string(),
                ),
            )),
            #[cfg(feature = "scitt")]
            Self::ScittError(e) => Err(AnsError::Scitt(e)),
        }
    }

    /// Convert a SCITT-aware outcome to a `Result`.
    ///
    /// Returns `Ok(Some(badge))` for badge or SCITT+badge verification,
    /// `Ok(None)` for pure SCITT verification without a badge, and
    /// `Err(..)` for any failure.
    ///
    /// This method is consistent with [`is_success()`](Self::is_success):
    /// every outcome where `is_success()` returns `true` maps to `Ok(..)`.
    #[cfg(feature = "scitt")]
    pub fn into_scitt_result(self) -> AnsResult<Option<Badge>> {
        match self {
            Self::Verified { badge, .. } => Ok(Some(badge)),
            Self::ScittVerified { badge, .. } => Ok(badge),
            other => other.into_result().map(Some),
        }
    }
}

/// SCITT verification tier policy.
///
/// Controls how SCITT and badge verification interact.
#[cfg(feature = "scitt")]
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub enum ScittTierPolicy {
    /// Try SCITT first; use the badge tier when either artifact is absent.
    ///
    /// Any supplied artifact must first verify and agree with the badge.
    /// Invalid or expired evidence rejects instead of causing a downgrade.
    #[default]
    ScittWithBadgeFallback,

    /// SCITT required; fail if SCITT verification doesn't succeed.
    ///
    /// Only safe when 100% of peers support SCITT. `TokenExpired` is a
    /// hard failure under this policy (no badge fallback available).
    /// Both the status token and receipt are required. Incomplete artifact
    /// pairs reject instead of succeeding at a weaker verification tier.
    RequireScitt,

    /// Badge first, enhance with SCITT if headers present.
    ///
    /// For gradual migration: existing badge verification runs first,
    /// SCITT supplements the result if headers are available.
    BadgeWithScittEnhancement,
}

#[cfg(feature = "scitt")]
impl ScittTierPolicy {
    fn allows_badge_fallback(self) -> bool {
        match self {
            Self::ScittWithBadgeFallback | Self::BadgeWithScittEnhancement => true,
            Self::RequireScitt => false,
        }
    }

    fn badge_first(self) -> bool {
        match self {
            Self::BadgeWithScittEnhancement => true,
            Self::ScittWithBadgeFallback | Self::RequireScitt => false,
        }
    }
}

#[cfg(feature = "scitt")]
#[derive(Clone, Copy)]
enum ScittPeer<'a> {
    Server(&'a Fqdn),
    Client,
}

#[cfg(feature = "scitt")]
impl<'a> ScittPeer<'a> {
    fn dialed_host(self) -> Option<&'a str> {
        match self {
            Self::Server(host) => Some(host.as_str()),
            Self::Client => None,
        }
    }
}

/// Configuration for SCITT verification.
#[cfg(feature = "scitt")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ScittConfig {
    /// How SCITT and badge verification interact.
    pub tier_policy: ScittTierPolicy,
    /// Clock skew tolerance for status token expiry checks, capped at ten minutes.
    pub clock_skew_tolerance: Duration,
}

#[cfg(feature = "scitt")]
impl Default for ScittConfig {
    fn default() -> Self {
        Self {
            tier_policy: ScittTierPolicy::default(),
            clock_skew_tolerance: Duration::from_secs(60),
        }
    }
}

#[cfg(feature = "scitt")]
impl ScittConfig {
    /// Create with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the tier policy.
    pub fn with_tier_policy(mut self, policy: ScittTierPolicy) -> Self {
        self.tier_policy = policy;
        self
    }

    /// Set the clock skew tolerance.
    pub fn with_clock_skew(mut self, tolerance: Duration) -> Self {
        self.clock_skew_tolerance = tolerance;
        self
    }
}

/// Failure handling policy.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub enum FailurePolicy {
    /// Reject on any failure (most secure).
    #[default]
    FailClosed,

    /// On an *indeterminate* lookup failure (DNS SERVFAIL/timeout, TL
    /// unreachable), accept a cached badge up to `max_staleness` old
    /// (ANS-6 §9.2). This may serve entries past the cache's freshness TTL,
    /// so the cache's [`CacheConfig::hard_ttl`](crate::CacheConfig) should
    /// be at least `max_staleness`.
    ///
    /// NXDOMAIN never takes this path: an affirmatively absent badge record
    /// is a determinate answer — possibly the post-revocation state — and
    /// rejects regardless of policy (ANS-6 §9.1).
    FailOpenWithCache {
        /// Maximum age of cached badge to accept.
        max_staleness: Duration,
    },
}

/// Require HTTPS and a host in the out-of-band trusted TL configuration.
fn validate_badge_domain(trusted: Option<&HashSet<String>>, url: &str) -> Result<(), TlogError> {
    let parsed = url::Url::parse(url)
        .map_err(|e| TlogError::InvalidUrl(format!("Badge URL is invalid: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(TlogError::InvalidUrl("Badge URL must use HTTPS".into()));
    }
    let domain = parsed
        .host_str()
        .ok_or_else(|| TlogError::InvalidUrl(format!("Badge URL has no host: {url}")))?;
    if trusted.is_some_and(|trusted| trusted.contains(domain)) {
        Ok(())
    } else {
        Err(TlogError::UntrustedDomain {
            domain: domain.to_string(),
            trusted: trusted.into_iter().flatten().cloned().collect(),
        })
    }
}

/// UNKNOWN is indeterminate, and must never replace a previously usable badge.
fn require_known_badge_status(badge: Badge) -> Result<Badge, TlogError> {
    if badge.status == BadgeStatus::Unknown {
        Err(TlogError::StatusUnknown)
    } else {
        Ok(badge)
    }
}

/// Keep determinate adverse evidence even if another TL request is unavailable.
fn record_tlog_error(previous: &mut Option<AnsError>, error: TlogError) {
    if !error.is_unavailable()
        || !matches!(
            previous,
            Some(AnsError::TransparencyLog(prior)) if !prior.is_unavailable()
        )
    {
        *previous = Some(AnsError::TransparencyLog(error));
    }
}

fn validate_badge_configuration(
    trusted: Option<&HashSet<String>>,
    cache: Option<&CacheConfig>,
    policy: FailurePolicy,
) -> AnsResult<()> {
    if trusted.is_none_or(HashSet::is_empty) {
        return Err(VerificationError::Configuration(
            "badge verification requires a non-empty trusted_ra_domains allowlist".into(),
        )
        .into());
    }
    if let (Some(cache), FailurePolicy::FailOpenWithCache { max_staleness }) = (cache, policy)
        && cache.hard_ttl.max(cache.default_ttl) < max_staleness
    {
        return Err(VerificationError::Configuration(
            "cache hard_ttl must be at least the failure policy's max_staleness".into(),
        )
        .into());
    }
    Ok(())
}

/// Server verifier for clients verifying agent servers.
pub struct ServerVerifier {
    dns_resolver: Arc<dyn DnsResolver>,
    tlog_client: Arc<dyn TransparencyLogClient>,
    cache: Option<Arc<BadgeCache>>,
    failure_policy: FailurePolicy,
    dane_policy: DanePolicy,
    /// Port to use for TLSA lookups (default: 443).
    dane_port: u16,
    /// Optional set of trusted RA domains for badge URL validation.
    trusted_ra_domains: Option<HashSet<String>>,
}

impl fmt::Debug for ServerVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerVerifier")
            .field("failure_policy", &self.failure_policy)
            .field("dane_policy", &self.dane_policy)
            .field("dane_port", &self.dane_port)
            .field("has_cache", &self.cache.is_some())
            .field("has_trusted_ra_domains", &self.trusted_ra_domains.is_some())
            .finish_non_exhaustive()
    }
}

impl ServerVerifier {
    /// Create a new builder.
    pub fn builder() -> ServerVerifierBuilder {
        ServerVerifierBuilder::default()
    }

    /// Verify an agent server.
    ///
    /// # Steps
    /// 1. DNS lookup for `_ans-badge` TXT record (with `_ra-badge` fallback)
    /// 2. Fetch preferred badge from transparency log (newest ACTIVE first)
    /// 3. Validate badge status
    /// 4. Compare certificate fingerprint to badge
    /// 5. On mismatch with multiple records, try all badges by fingerprint
    ///    (handles multi-version transitions where both versions are ACTIVE)
    /// 6. If still no match, refresh-on-mismatch (handles cert renewal)
    /// 7. Compare certificate CN to badge agent.host
    /// 8. Enforce the configured DANE policy, including cache hits
    pub async fn verify(&self, fqdn: &Fqdn, server_cert: &CertIdentity) -> VerificationOutcome {
        let outcome = self.verify_badge(fqdn, server_cert).await;
        self.enforce_dane(fqdn, server_cert, outcome).await
    }

    async fn verify_badge(&self, fqdn: &Fqdn, server_cert: &CertIdentity) -> VerificationOutcome {
        tracing::info!(fqdn = %fqdn, "Starting server verification");
        tracing::debug!(
            cert_cn = ?server_cert.common_name,
            cert_fingerprint = %server_cert.fingerprint,
            "Certificate details"
        );

        // Check cache first — scan all versioned badges by fingerprint
        if let Some(cache) = &self.cache {
            let cached_badges = cache.get_all_for_fqdn(fqdn).await;
            if !cached_badges.is_empty() {
                tracing::debug!(fqdn = %fqdn, count = cached_badges.len(), "Scanning cached badges");
                for cached in &cached_badges {
                    let outcome = self.verify_against_badge(&cached.badge, server_cert, fqdn, true);
                    if outcome.is_success() {
                        tracing::debug!(fqdn = %fqdn, "Cache hit — badge matched");
                        return outcome;
                    }
                }
                // No cached badge matched — fall through to DNS+TLog
                tracing::info!(fqdn = %fqdn, "No cached badge matched fingerprint, fetching fresh");
            }
        }

        // DNS lookup
        tracing::debug!(fqdn = %fqdn, "Performing DNS lookup for _ans-badge / _ra-badge");
        let records = match self.dns_resolver.lookup_badge(fqdn).await {
            Ok(DnsLookupResult::Found(records)) => {
                tracing::debug!(count = records.len(), "Found badge records");
                for (i, r) in records.iter().enumerate() {
                    tracing::debug!(index = i, version = ?r.version, url = %r.url, "Badge record");
                }
                records
            }
            Ok(DnsLookupResult::NotFound) => {
                if let Some(cache) = &self.cache {
                    cache.invalidate_fqdn(fqdn).await;
                }
                tracing::warn!(fqdn = %fqdn, "No badge record found - not an ANS agent");
                return VerificationOutcome::NotAnsAgent {
                    fqdn: fqdn.to_string(),
                };
            }
            Err(e) => {
                tracing::error!(fqdn = %fqdn, error = %e, "DNS lookup failed");
                return self.handle_dns_error(e, fqdn, server_cert).await;
            }
        };

        // Server certs don't contain version info. Try all badge records by
        // fingerprint to handle multi-version transitions where both versions
        // are ACTIVE (see AGENT_TO_AGENT_FLOW §5.3).
        self.verify_against_records(&records, fqdn, server_cert)
            .await
    }

    /// DANE is an independent policy on every successful server check,
    /// including cached/stale badges and SCITT outcomes (ANS-6 §5.3).
    async fn enforce_dane(
        &self,
        fqdn: &Fqdn,
        server_cert: &CertIdentity,
        outcome: VerificationOutcome,
    ) -> VerificationOutcome {
        if !outcome.is_success() {
            return outcome;
        }

        // Perform DANE verification if enabled
        if self.dane_policy.should_verify() {
            match self.verify_dane(fqdn, server_cert).await {
                Ok(result) => {
                    if !result.is_acceptable(self.dane_policy) {
                        tracing::error!(
                            fqdn = %fqdn,
                            dane_policy = ?self.dane_policy,
                            "DANE verification failed"
                        );
                        return VerificationOutcome::DaneError(DaneError::FingerprintMismatch);
                    }
                }
                Err(e) => {
                    tracing::error!(fqdn = %fqdn, error = %e, "DANE verification error");
                    return VerificationOutcome::DaneError(e);
                }
            }
        }

        outcome
    }

    /// Try all badge records to find one matching the server certificate.
    ///
    /// Server certificates don't contain version info, so during multi-version
    /// transitions (where multiple versions are ACTIVE), we must try each badge
    /// by fingerprint comparison. Prefers newest ACTIVE badge, falls back to
    /// older versions and AHP-deprecated badges.
    ///
    /// If no badge matches from any record, falls back to refresh-on-mismatch
    /// (handles the certificate renewal case where the `TLog` was recently updated).
    async fn verify_against_records(
        &self,
        records: &[BadgeRecord],
        fqdn: &Fqdn,
        server_cert: &CertIdentity,
    ) -> VerificationOutcome {
        // Sort by version descending (newest first)
        let mut sorted: Vec<_> = records.iter().collect();
        sorted.sort_by(|a, b| b.version.cmp(&a.version));

        // Pre-populate the version index from DNS records
        if let Some(cache) = &self.cache {
            let versions: Vec<Version> =
                sorted.iter().filter_map(|r| r.version().cloned()).collect();
            if !versions.is_empty() {
                cache.set_version_index(fqdn, versions).await;
            }
        }

        // Fetch all badges in parallel
        let results = self.fetch_badges_parallel(&sorted).await;

        let mut last_mismatch: Option<VerificationOutcome> = None;
        let mut last_error: Option<AnsError> = None;

        for (record, result) in results {
            let badge = match result {
                Ok(b) => b,
                Err(e) => {
                    tracing::debug!(url = %record.url, error = %e, "Failed to fetch badge, trying next");
                    if !e.is_unavailable()
                        && let Some(cache) = &self.cache
                    {
                        cache.invalidate_fqdn(fqdn).await;
                    }
                    record_tlog_error(&mut last_error, e);
                    continue;
                }
            };

            tracing::debug!(
                version = ?record.version,
                status = ?badge.status,
                "Checking badge record"
            );

            // Cache every successfully fetched badge by version
            if let Some(cache) = &self.cache {
                let version = record
                    .version()
                    .cloned()
                    .or_else(|| badge.agent_version().parse::<Version>().ok());
                if let Some(v) = &version {
                    cache.insert_for_fqdn_version(fqdn, v, badge.clone()).await;
                    tracing::debug!(fqdn = %fqdn, version = %v, "Cached badge by version");
                }
            }

            let outcome = self.verify_against_badge(&badge, server_cert, fqdn, true);

            match &outcome {
                VerificationOutcome::Verified { .. } => {
                    return outcome;
                }
                VerificationOutcome::FingerprintMismatch { .. } => {
                    tracing::debug!(version = ?record.version, "Fingerprint mismatch, trying next record");
                    last_mismatch = Some(outcome);
                }
                // Non-fingerprint failures (status rejected, hostname mismatch) are terminal
                _ => return outcome,
            }
        }

        // No badge matched by fingerprint. Try refresh-on-mismatch for the
        // cert renewal case (TLog updated after our DNS lookup).
        if last_mismatch.is_some() {
            tracing::info!(fqdn = %fqdn, "No badge matched, attempting refresh-on-mismatch");
            return self.verify_with_refresh(fqdn, server_cert).await;
        }

        // All fetches failed
        match last_error {
            Some(e) => self.handle_ans_error(e, fqdn, server_cert).await,
            None => VerificationOutcome::NotAnsAgent {
                fqdn: fqdn.to_string(),
            },
        }
    }

    /// Perform DANE/TLSA verification.
    async fn verify_dane(
        &self,
        fqdn: &Fqdn,
        cert: &CertIdentity,
    ) -> Result<DaneVerificationResult, DaneError> {
        tracing::debug!(
            fqdn = %fqdn,
            port = self.dane_port,
            policy = ?self.dane_policy,
            "Starting DANE verification"
        );

        let tlsa_records = self
            .dns_resolver
            .get_tlsa_records(fqdn, self.dane_port)
            .await?;

        verify_dane_cert(&tlsa_records, cert, self.dane_policy, fqdn, self.dane_port)
    }

    /// Pre-fetch badges for caching (before TLS connection).
    ///
    /// Fetches ALL badge records from DNS, then fetches and caches each badge
    /// by version. Returns the preferred (newest active) badge.
    pub async fn prefetch(&self, fqdn: &Fqdn) -> Result<Badge, AnsError> {
        let records = match self.dns_resolver.lookup_badge(fqdn).await {
            Ok(DnsLookupResult::Found(records)) => records,
            Ok(DnsLookupResult::NotFound) => {
                if let Some(cache) = &self.cache {
                    cache.invalidate_fqdn(fqdn).await;
                }
                return Err(AnsError::Dns(DnsError::NotFound {
                    fqdn: fqdn.to_string(),
                }));
            }
            Err(e) => {
                if !e.is_unavailable()
                    && let Some(cache) = &self.cache
                {
                    cache.invalidate_fqdn(fqdn).await;
                }
                return Err(AnsError::Dns(e));
            }
        };

        // Sort by version descending (newest first)
        let mut sorted: Vec<_> = records.iter().collect();
        sorted.sort_by(|a, b| b.version.cmp(&a.version));

        // Pre-populate the version index from DNS records
        if let Some(cache) = &self.cache {
            let versions: Vec<Version> =
                sorted.iter().filter_map(|r| r.version().cloned()).collect();
            if !versions.is_empty() {
                cache.set_version_index(fqdn, versions).await;
            }
        }

        // Fetch ALL badges in parallel, then process results
        let results = self.fetch_badges_parallel(&sorted).await;

        let mut preferred: Option<Badge> = None;
        let mut last_error = None;

        for (record, result) in results {
            match result {
                Ok(badge) => {
                    // Cache by version
                    if let Some(cache) = &self.cache {
                        let version = record
                            .version()
                            .cloned()
                            .or_else(|| badge.agent_version().parse::<Version>().ok());
                        if let Some(v) = &version {
                            cache.insert_for_fqdn_version(fqdn, v, badge.clone()).await;
                            tracing::debug!(fqdn = %fqdn, version = %v, "Prefetch: cached badge");
                        }
                    }

                    // Track preferred (first active, then deprecated, as fallback)
                    if preferred.is_none()
                        && (badge.status.is_active() || badge.status == BadgeStatus::Deprecated)
                    {
                        preferred = Some(badge);
                    }
                }
                Err(e) => {
                    if !e.is_unavailable()
                        && let Some(cache) = &self.cache
                    {
                        cache.invalidate_fqdn(fqdn).await;
                    }
                    record_tlog_error(&mut last_error, e);
                }
            }
        }

        match preferred {
            Some(badge) => Ok(badge),
            None => match last_error {
                Some(e) => Err(e),
                None => Err(AnsError::TransparencyLog(TlogError::InvalidResponse(
                    "no badge records available".to_string(),
                ))),
            },
        }
    }

    /// Refresh-on-mismatch: invalidate cache, re-fetch from DNS and `TLog`, re-verify.
    ///
    /// Called when no badge record matched by fingerprint. Handles the cert
    /// renewal case where the `TLog` was updated after the initial fetch.
    /// Tries all records to also handle multi-version transitions.
    async fn verify_with_refresh(
        &self,
        fqdn: &Fqdn,
        server_cert: &CertIdentity,
    ) -> VerificationOutcome {
        // Invalidate all cached badges for this FQDN
        if let Some(cache) = &self.cache {
            cache.invalidate_fqdn(fqdn).await;
        }

        // Re-fetch from DNS + tlog, trying all records
        let records = match self.dns_resolver.lookup_badge(fqdn).await {
            Ok(DnsLookupResult::Found(records)) => records,
            Ok(DnsLookupResult::NotFound) => {
                return VerificationOutcome::NotAnsAgent {
                    fqdn: fqdn.to_string(),
                };
            }
            Err(e) => return VerificationOutcome::DnsError(e),
        };

        // Try all records — this is the final answer (no further refresh)
        self.verify_against_records_final(&records, fqdn, server_cert)
            .await
    }

    /// Try all badge records without further refresh fallback (terminal attempt).
    async fn verify_against_records_final(
        &self,
        records: &[BadgeRecord],
        fqdn: &Fqdn,
        server_cert: &CertIdentity,
    ) -> VerificationOutcome {
        let mut sorted: Vec<_> = records.iter().collect();
        sorted.sort_by(|a, b| b.version.cmp(&a.version));

        // Pre-populate the version index from DNS records
        if let Some(cache) = &self.cache {
            let versions: Vec<Version> =
                sorted.iter().filter_map(|r| r.version().cloned()).collect();
            if !versions.is_empty() {
                cache.set_version_index(fqdn, versions).await;
            }
        }

        // Fetch all badges in parallel
        let results = self.fetch_badges_parallel(&sorted).await;

        let mut last_mismatch: Option<VerificationOutcome> = None;
        let mut last_error: Option<AnsError> = None;

        for (record, result) in results {
            let badge = match result {
                Ok(b) => b,
                Err(e) => {
                    if !e.is_unavailable()
                        && let Some(cache) = &self.cache
                    {
                        cache.invalidate_fqdn(fqdn).await;
                    }
                    record_tlog_error(&mut last_error, e);
                    continue;
                }
            };

            // Cache every successfully fetched badge by version
            if let Some(cache) = &self.cache {
                let version = record
                    .version()
                    .cloned()
                    .or_else(|| badge.agent_version().parse::<Version>().ok());
                if let Some(v) = &version {
                    cache.insert_for_fqdn_version(fqdn, v, badge.clone()).await;
                }
            }

            let outcome = self.verify_against_badge(&badge, server_cert, fqdn, true);

            match &outcome {
                VerificationOutcome::Verified { .. } => {
                    return outcome;
                }
                VerificationOutcome::FingerprintMismatch { .. } => {
                    last_mismatch = Some(outcome);
                }
                _ => return outcome,
            }
        }

        // Return last mismatch or last error
        if let Some(mismatch) = last_mismatch {
            return mismatch;
        }
        match last_error {
            Some(e) => self.handle_ans_error(e, fqdn, server_cert).await,
            None => VerificationOutcome::NotAnsAgent {
                fqdn: fqdn.to_string(),
            },
        }
    }

    /// Fetch badges from the transparency log in parallel.
    ///
    /// Validates badge domains first (pure check), then fires all HTTP requests
    /// concurrently via `join_all`. Returns results paired with their records,
    /// preserving the input ordering.
    async fn fetch_badges_parallel<'a>(
        &self,
        records: &'a [&'a BadgeRecord],
    ) -> Vec<(&'a BadgeRecord, Result<Badge, TlogError>)> {
        // Pair each record with a future: domain-invalid records get an
        // immediate Err, valid ones get a real TLog fetch.
        let futures: Vec<_> = records
            .iter()
            .map(|record| {
                let tlog = &self.tlog_client;
                let trusted = &self.trusted_ra_domains;
                async move {
                    if let Err(e) = validate_badge_domain(trusted.as_ref(), &record.url) {
                        (*record, Err(e))
                    } else {
                        let result = tlog
                            .fetch_badge(&record.url)
                            .await
                            .and_then(require_known_badge_status);
                        (*record, result)
                    }
                }
            })
            .collect();

        join_all(futures).await
    }

    #[allow(clippy::unused_self)] // logically part of ServerVerifier; may use self in future
    fn verify_against_badge(
        &self,
        badge: &Badge,
        cert: &CertIdentity,
        dialed: &Fqdn,
        is_server: bool,
    ) -> VerificationOutcome {
        let cert_type = if is_server { "server" } else { "identity" };
        tracing::debug!(cert_type, "Verifying certificate against badge");

        // Check status
        if !badge.status.is_valid_for_connection() {
            tracing::warn!(
                status = ?badge.status,
                "Badge status is not valid for connections"
            );
            return VerificationOutcome::InvalidStatus {
                status: badge.status,
                badge: badge.clone(),
            };
        }
        tracing::debug!(status = ?badge.status, "Badge status is valid");

        // Compare fingerprint
        let expected_fp = if is_server {
            badge.server_cert_fingerprint()
        } else {
            badge.identity_cert_fingerprint()
        };

        tracing::debug!(
            expected = %expected_fp,
            actual = %cert.fingerprint,
            "Comparing certificate fingerprints"
        );

        let fingerprint_matches = if is_server {
            badge
                .server_cert_fingerprints()
                .any(|fp| cert.fingerprint.matches(fp))
        } else {
            badge
                .identity_cert_fingerprints()
                .any(|fp| cert.fingerprint.matches(fp))
        };
        if !fingerprint_matches {
            tracing::error!(
                expected = %expected_fp,
                actual = %cert.fingerprint,
                "Certificate fingerprint MISMATCH"
            );
            return VerificationOutcome::FingerprintMismatch {
                expected: expected_fp.to_string(),
                actual: cert.fingerprint.to_string(),
                badge: badge.clone(),
            };
        }
        tracing::debug!("Fingerprint matches");

        // Compare hostnames, anchored to the host the caller dialed (ANS-6
        // §5.1): badge fields alone verify a consistent story, not the right
        // peer, so both the badge's agent.host and the certificate's host
        // must equal the dialed name.
        let dialed_host = dialed.as_str();
        let badge_host = badge.agent_host();
        let cert_host = cert.fqdn().unwrap_or("");

        tracing::debug!(
            dialed = %dialed_host,
            badge = %badge_host,
            cert = %cert_host,
            "Comparing hostnames against the dialed host"
        );

        if !badge_host.eq_ignore_ascii_case(dialed_host) {
            tracing::error!(
                dialed = %dialed_host,
                badge = %badge_host,
                "Badge agent.host does not match the dialed host"
            );
            return VerificationOutcome::HostnameMismatch {
                expected: dialed_host.to_string(),
                actual: badge_host.to_string(),
                badge: badge.clone(),
            };
        }

        if !cert_host.eq_ignore_ascii_case(dialed_host) {
            tracing::error!(
                dialed = %dialed_host,
                cert = %cert_host,
                "Certificate hostname does not match the dialed host"
            );
            return VerificationOutcome::HostnameMismatch {
                expected: dialed_host.to_string(),
                actual: cert_host.to_string(),
                badge: badge.clone(),
            };
        }

        tracing::info!(
            agent = %badge.agent_name(),
            host = %badge.agent_host(),
            "Verification SUCCESSFUL"
        );
        VerificationOutcome::Verified {
            badge: badge.clone(),
            matched_fingerprint: cert.fingerprint.clone(),
        }
    }

    async fn handle_dns_error(
        &self,
        error: DnsError,
        fqdn: &Fqdn,
        cert: &CertIdentity,
    ) -> VerificationOutcome {
        // ANS-6 §9.1: NXDOMAIN is a determinate answer — possibly the
        // post-revocation state — not a lookup failure. Reject without
        // consulting the cache: fail-open-with-cache applies to an
        // unreachable TL, never to a record that is affirmatively gone.
        if !error.is_unavailable() {
            if let Some(cache) = &self.cache {
                cache.invalidate_fqdn(fqdn).await;
            }
            return VerificationOutcome::DnsError(error);
        }
        match self.failure_policy {
            FailurePolicy::FailClosed => VerificationOutcome::DnsError(error),
            FailurePolicy::FailOpenWithCache { max_staleness } => {
                if let Some(cache) = &self.cache {
                    for cached in cache.get_all_for_fqdn_allow_stale(fqdn).await {
                        if cached.fetched_at.elapsed() < max_staleness {
                            let outcome =
                                self.verify_against_badge(&cached.badge, cert, fqdn, true);
                            if outcome.is_success() {
                                return outcome;
                            }
                        }
                    }
                }
                VerificationOutcome::DnsError(error)
            }
        }
    }

    async fn handle_ans_error(
        &self,
        error: AnsError,
        fqdn: &Fqdn,
        cert: &CertIdentity,
    ) -> VerificationOutcome {
        // ANS-6 §9: only an indeterminate outage permits stale evidence.
        // Keep rejection sticky across a later outage by removing old state.
        let may_use_stale = match &error {
            AnsError::Dns(e) => e.is_unavailable(),
            AnsError::TransparencyLog(e) => e.is_unavailable(),
            _ => false,
        };
        if !may_use_stale && let Some(cache) = &self.cache {
            cache.invalidate_fqdn(fqdn).await;
        }
        match self.failure_policy {
            FailurePolicy::FailClosed => match error {
                AnsError::TransparencyLog(e) => VerificationOutcome::TlogError(e),
                AnsError::Dns(e) => VerificationOutcome::DnsError(e),
                AnsError::Certificate(e) => VerificationOutcome::CertError(e),
                AnsError::Parse(e) => VerificationOutcome::ParseError(e),
                AnsError::Verification(_) => VerificationOutcome::NotAnsAgent {
                    fqdn: fqdn.to_string(),
                },
                // SCITT errors should not reach badge-path error handling;
                // if they do, log loudly and treat as a generic verification failure.
                #[cfg(feature = "scitt")]
                AnsError::Scitt(ref e) => {
                    tracing::error!(
                        error = %e,
                        fqdn = %fqdn,
                        "BUG: ScittError reached badge-path error handler — treating as NotAnsAgent"
                    );
                    VerificationOutcome::NotAnsAgent {
                        fqdn: fqdn.to_string(),
                    }
                }
            },
            FailurePolicy::FailOpenWithCache { max_staleness } => {
                if may_use_stale && let Some(cache) = &self.cache {
                    for cached in cache.get_all_for_fqdn_allow_stale(fqdn).await {
                        if cached.fetched_at.elapsed() < max_staleness {
                            let outcome =
                                self.verify_against_badge(&cached.badge, cert, fqdn, true);
                            if outcome.is_success() {
                                return outcome;
                            }
                        }
                    }
                }
                match error {
                    AnsError::TransparencyLog(e) => VerificationOutcome::TlogError(e),
                    AnsError::Dns(e) => VerificationOutcome::DnsError(e),
                    AnsError::Certificate(e) => VerificationOutcome::CertError(e),
                    AnsError::Parse(e) => VerificationOutcome::ParseError(e),
                    AnsError::Verification(_) => VerificationOutcome::NotAnsAgent {
                        fqdn: fqdn.to_string(),
                    },
                    // SCITT errors should not reach badge-path error handling;
                    // if they do, log loudly and treat as a generic verification failure.
                    #[cfg(feature = "scitt")]
                    AnsError::Scitt(ref e) => {
                        tracing::error!(
                            error = %e,
                            fqdn = %fqdn,
                            "BUG: ScittError reached badge-path error handler — treating as NotAnsAgent"
                        );
                        VerificationOutcome::NotAnsAgent {
                            fqdn: fqdn.to_string(),
                        }
                    }
                }
            }
        }
    }
}

/// Builder for `ServerVerifier`.
#[derive(Default)]
pub struct ServerVerifierBuilder {
    dns_resolver: Option<Arc<dyn DnsResolver>>,
    tlog_client: Option<Arc<dyn TransparencyLogClient>>,
    cache: Option<Arc<BadgeCache>>,
    failure_policy: FailurePolicy,
    dane_policy: DanePolicy,
    dane_port: Option<u16>,
    trusted_ra_domains: Option<HashSet<String>>,
}

impl fmt::Debug for ServerVerifierBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerVerifierBuilder")
            .field("failure_policy", &self.failure_policy)
            .field("dane_policy", &self.dane_policy)
            .field("dane_port", &self.dane_port)
            .field("has_dns_resolver", &self.dns_resolver.is_some())
            .field("has_tlog_client", &self.tlog_client.is_some())
            .field("has_cache", &self.cache.is_some())
            .finish_non_exhaustive()
    }
}

impl ServerVerifierBuilder {
    /// Set a custom DNS resolver.
    pub fn dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    /// Set a custom transparency log client.
    pub fn tlog_client(mut self, client: Arc<dyn TransparencyLogClient>) -> Self {
        self.tlog_client = Some(client);
        self
    }

    /// Enable caching with default configuration.
    pub fn with_cache(mut self) -> Self {
        self.cache = Some(Arc::new(BadgeCache::with_defaults()));
        self
    }

    /// Enable caching with custom configuration.
    pub fn with_cache_config(mut self, config: CacheConfig) -> Self {
        self.cache = Some(Arc::new(BadgeCache::new(config)));
        self
    }

    /// Use an existing cache.
    pub fn cache(mut self, cache: Arc<BadgeCache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Set the failure policy.
    pub fn failure_policy(mut self, policy: FailurePolicy) -> Self {
        self.failure_policy = policy;
        self
    }

    /// Set the DANE/TLSA verification policy.
    ///
    /// - `DanePolicy::Disabled`: Skip DANE verification entirely (default)
    /// - `DanePolicy::ValidateIfPresent`: Verify TLSA if records exist, skip if not
    /// - `DanePolicy::Required`: Require TLSA records to exist and match
    pub fn dane_policy(mut self, policy: DanePolicy) -> Self {
        self.dane_policy = policy;
        self
    }

    /// Enable DANE verification if TLSA records are present.
    ///
    /// This is a convenience method equivalent to `.dane_policy(DanePolicy::ValidateIfPresent)`.
    pub fn with_dane_if_present(mut self) -> Self {
        self.dane_policy = DanePolicy::ValidateIfPresent;
        self
    }

    /// Require DANE verification (fail if no TLSA records).
    ///
    /// This is a convenience method equivalent to `.dane_policy(DanePolicy::Required)`.
    pub fn require_dane(mut self) -> Self {
        self.dane_policy = DanePolicy::Required;
        self
    }

    /// Set the port for TLSA lookups (default: 443).
    pub fn dane_port(mut self, port: u16) -> Self {
        self.dane_port = Some(port);
        self
    }

    /// Restrict badge URL fetches to a set of trusted RA domains.
    ///
    /// When configured, badge URLs discovered via DNS TXT records will be
    /// validated against this set before any HTTP request is made. URLs
    /// pointing to hosts not in the set are rejected with
    /// `TlogError::UntrustedDomain`.
    ///
    /// Required: an absent or empty allowlist makes [`Self::build`] fail.
    pub fn trusted_ra_domains(
        mut self,
        domains: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.trusted_ra_domains = Some(
            domains
                .into_iter()
                .map(|domain| domain.into().to_ascii_lowercase())
                .collect(),
        );
        self
    }

    /// Build the verifier.
    pub async fn build(self) -> AnsResult<ServerVerifier> {
        validate_badge_configuration(
            self.trusted_ra_domains.as_ref(),
            self.cache.as_deref().map(BadgeCache::config),
            self.failure_policy,
        )?;
        let dns_resolver = match self.dns_resolver {
            Some(r) => r,
            None => Arc::new(
                HickoryDnsResolver::new()
                    .await
                    .map_err(|e| AnsError::Dns(DnsError::ResolverError(e.to_string())))?,
            ),
        };

        let tlog_client = self
            .tlog_client
            .unwrap_or_else(|| Arc::new(HttpTransparencyLogClient::new()));

        Ok(ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: self.cache,
            failure_policy: self.failure_policy,
            dane_policy: self.dane_policy,
            dane_port: self.dane_port.unwrap_or(443),
            trusted_ra_domains: self.trusted_ra_domains,
        })
    }
}

/// Client verifier for servers verifying mTLS agent clients.
pub struct ClientVerifier {
    dns_resolver: Arc<dyn DnsResolver>,
    tlog_client: Arc<dyn TransparencyLogClient>,
    cache: Option<Arc<BadgeCache>>,
    failure_policy: FailurePolicy,
    /// Optional set of trusted RA domains for badge URL validation.
    trusted_ra_domains: Option<HashSet<String>>,
}

impl fmt::Debug for ClientVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientVerifier")
            .field("failure_policy", &self.failure_policy)
            .field("has_cache", &self.cache.is_some())
            .field("has_trusted_ra_domains", &self.trusted_ra_domains.is_some())
            .finish_non_exhaustive()
    }
}

impl ClientVerifier {
    /// Create a new builder.
    pub fn builder() -> ClientVerifierBuilder {
        ClientVerifierBuilder::default()
    }

    /// Verify an mTLS client certificate.
    ///
    /// # Steps
    /// 1. Extract CN (FQDN) and URI SAN (`ANSName`) from certificate
    /// 2. Parse version from `ANSName`
    /// 3. DNS lookup for `_ans-badge` (with `_ra-badge` fallback) using CN as FQDN
    /// 4. Select badge matching version from certificate
    /// 5. Compare identity cert fingerprint, CN, and URI SAN to badge
    /// 6. On fingerprint mismatch, refresh badge and re-verify once
    #[allow(clippy::too_many_lines)] // verification flow reads best as a single method
    pub async fn verify(&self, client_cert: &CertIdentity) -> VerificationOutcome {
        tracing::info!("Starting mTLS client verification");
        tracing::debug!(
            cn = ?client_cert.common_name,
            dns_sans = ?client_cert.dns_sans,
            uri_sans = ?client_cert.uri_sans,
            fingerprint = %client_cert.fingerprint,
            "Client certificate details"
        );

        // Extract FQDN from certificate
        let Some(fqdn_str) = client_cert.fqdn() else {
            tracing::error!("No CN or DNS SAN found in client certificate");
            return VerificationOutcome::CertError(CryptoError::NoCommonName);
        };

        let fqdn = match Fqdn::new(fqdn_str) {
            Ok(f) => f,
            Err(e) => {
                tracing::error!(fqdn = %fqdn_str, error = %e, "Invalid FQDN in certificate");
                return VerificationOutcome::ParseError(e);
            }
        };
        tracing::debug!(fqdn = %fqdn, "Extracted FQDN from certificate");

        // Extract ANS name and version from URI SAN
        let ans_name = if let Some(n) = client_cert.ans_name() {
            tracing::debug!(ans_name = %n, "Found ANS name in URI SAN");
            n
        } else {
            tracing::error!(uri_sans = ?client_cert.uri_sans, "No ANS name (ans://) found in URI SANs");
            return VerificationOutcome::CertError(CryptoError::NoUriSan);
        };

        let version = ans_name.version().clone();
        tracing::debug!(version = %version, "Parsed version from ANS name");

        // Check cache first
        if let Some(cache) = &self.cache
            && let Some(cached) = cache.get_by_fqdn_version(&fqdn, &version).await
        {
            tracing::debug!(fqdn = %fqdn, version = %version, "Using cached badge");
            let outcome = self.verify_client_against_badge(&cached.badge, client_cert, &ans_name);
            // Refresh-on-mismatch for cached badges
            if matches!(outcome, VerificationOutcome::FingerprintMismatch { .. }) {
                tracing::info!(fqdn = %fqdn, "Fingerprint mismatch on cached badge, refreshing");
                return self
                    .verify_client_with_refresh(&fqdn, &version, client_cert, &ans_name)
                    .await;
            }
            return outcome;
        }

        // DNS lookup
        tracing::debug!(fqdn = %fqdn, version = %version, "Looking up badge for version");
        let badge_record = match self
            .dns_resolver
            .find_badge_for_version(&fqdn, &version)
            .await
        {
            Ok(Some(record)) => {
                tracing::debug!(url = %record.url, "Found badge record for version");
                record
            }
            Ok(None) => {
                // The requested version is no longer published. Do not keep
                // its old positive state if a subsequent lookup times out.
                if let Some(cache) = &self.cache {
                    cache
                        .invalidate(&CacheKey::fqdn_version(&fqdn, &version))
                        .await;
                }
                tracing::warn!(%fqdn, %version, "Caller badge version is not published");
                return VerificationOutcome::VersionNotPublished {
                    fqdn: fqdn.to_string(),
                    version,
                };
            }
            Err(e) => {
                tracing::error!(error = %e, "DNS lookup failed");
                return self
                    .handle_dns_error(e, &fqdn, &version, client_cert, &ans_name)
                    .await;
            }
        };

        // Validate badge URL domain before fetching
        if let Err(e) = validate_badge_domain(self.trusted_ra_domains.as_ref(), &badge_record.url) {
            return self
                .handle_tlog_error(e, &fqdn, &version, client_cert, &ans_name)
                .await;
        }

        // Fetch badge
        tracing::debug!(url = %badge_record.url, "Fetching badge from transparency log");
        let badge = match self
            .tlog_client
            .fetch_badge(&badge_record.url)
            .await
            .and_then(require_known_badge_status)
        {
            Ok(b) => {
                tracing::debug!(
                    status = ?b.status,
                    agent_host = %b.agent_host(),
                    ans_name = %b.agent_name(),
                    "Fetched badge successfully"
                );
                b
            }
            Err(e) => {
                tracing::error!(url = %badge_record.url, error = %e, "Failed to fetch badge");
                return self
                    .handle_tlog_error(e, &fqdn, &version, client_cert, &ans_name)
                    .await;
            }
        };

        // Cache the badge (tracked for multi-version lookups)
        if let Some(cache) = &self.cache {
            cache
                .insert_for_fqdn_version(&fqdn, &version, badge.clone())
                .await;
            tracing::debug!(fqdn = %fqdn, version = %version, "Cached badge");
        }

        let outcome = self.verify_client_against_badge(&badge, client_cert, &ans_name);
        // Refresh-on-mismatch for freshly fetched badges
        if matches!(outcome, VerificationOutcome::FingerprintMismatch { .. }) {
            tracing::info!(fqdn = %fqdn, "Fingerprint mismatch, attempting refresh");
            return self
                .verify_client_with_refresh(&fqdn, &version, client_cert, &ans_name)
                .await;
        }
        outcome
    }

    #[allow(clippy::unused_self)] // logically part of ClientVerifier; may use self in future
    fn verify_client_against_badge(
        &self,
        badge: &Badge,
        cert: &CertIdentity,
        ans_name: &AnsName,
    ) -> VerificationOutcome {
        tracing::debug!("Verifying client certificate against badge");

        // Check status
        if !badge.status.is_valid_for_connection() {
            tracing::warn!(status = ?badge.status, "Badge status is not valid for connections");
            return VerificationOutcome::InvalidStatus {
                status: badge.status,
                badge: badge.clone(),
            };
        }
        tracing::debug!(status = ?badge.status, "Badge status is valid");

        // Compare fingerprint (identity cert for mTLS clients)
        let expected_fp = badge.identity_cert_fingerprint();
        tracing::debug!(
            expected = %expected_fp,
            actual = %cert.fingerprint,
            "Comparing identity certificate fingerprints"
        );

        if !badge
            .identity_cert_fingerprints()
            .any(|fp| cert.fingerprint.matches(fp))
        {
            tracing::error!(
                expected = %expected_fp,
                actual = %cert.fingerprint,
                "Identity certificate fingerprint MISMATCH"
            );
            return VerificationOutcome::FingerprintMismatch {
                expected: expected_fp.to_string(),
                actual: cert.fingerprint.to_string(),
                badge: badge.clone(),
            };
        }
        tracing::debug!("Identity fingerprint matches");

        // Compare hostname
        let expected_host = badge.agent_host();
        let actual_host = cert.fqdn().unwrap_or("");
        tracing::debug!(
            expected = %expected_host,
            actual = %actual_host,
            "Comparing hostnames"
        );

        if !actual_host.eq_ignore_ascii_case(expected_host) {
            tracing::error!(
                expected = %expected_host,
                actual = %actual_host,
                "Hostname MISMATCH"
            );
            return VerificationOutcome::HostnameMismatch {
                expected: expected_host.to_string(),
                actual: actual_host.to_string(),
                badge: badge.clone(),
            };
        }
        tracing::debug!("Hostname matches");

        // Compare ANS name
        let expected_ans_name = badge.agent_name();
        tracing::debug!(
            expected = %expected_ans_name,
            actual = %ans_name,
            "Comparing ANS names"
        );

        if ans_name.to_string() != expected_ans_name {
            tracing::error!(
                expected = %expected_ans_name,
                actual = %ans_name,
                "ANS name MISMATCH"
            );
            return VerificationOutcome::AnsNameMismatch {
                expected: expected_ans_name.to_string(),
                actual: ans_name.to_string(),
                badge: badge.clone(),
            };
        }

        tracing::info!(
            agent = %badge.agent_name(),
            host = %badge.agent_host(),
            "Client verification SUCCESSFUL"
        );
        VerificationOutcome::Verified {
            badge: badge.clone(),
            matched_fingerprint: cert.fingerprint.clone(),
        }
    }

    /// Refresh-on-mismatch for client verification.
    ///
    /// Invalidates the cache, re-fetches the badge from the transparency log,
    /// and re-verifies. This handles certificate renewals where the badge
    /// was updated but the verifier had a stale copy.
    async fn verify_client_with_refresh(
        &self,
        fqdn: &Fqdn,
        version: &Version,
        client_cert: &CertIdentity,
        ans_name: &AnsName,
    ) -> VerificationOutcome {
        // Invalidate cache
        if let Some(cache) = &self.cache {
            cache
                .invalidate(&CacheKey::fqdn_version(fqdn, version))
                .await;
        }

        // Re-fetch from DNS
        let badge_record = match self
            .dns_resolver
            .find_badge_for_version(fqdn, version)
            .await
        {
            Ok(Some(record)) => record,
            Ok(None) => {
                tracing::warn!(%fqdn, %version, "Caller badge version is not published");
                return VerificationOutcome::VersionNotPublished {
                    fqdn: fqdn.to_string(),
                    version: version.clone(),
                };
            }
            Err(e) => return VerificationOutcome::DnsError(e),
        };

        // Validate badge URL domain before re-fetch
        if let Err(e) = validate_badge_domain(self.trusted_ra_domains.as_ref(), &badge_record.url) {
            return VerificationOutcome::TlogError(e);
        }

        // Re-fetch badge from transparency log
        let badge = match self
            .tlog_client
            .fetch_badge(&badge_record.url)
            .await
            .and_then(require_known_badge_status)
        {
            Ok(b) => b,
            Err(e) => return VerificationOutcome::TlogError(e),
        };

        // Cache the refreshed badge (tracked for multi-version lookups)
        if let Some(cache) = &self.cache {
            cache
                .insert_for_fqdn_version(fqdn, version, badge.clone())
                .await;
        }

        // Re-verify — this is the final answer
        self.verify_client_against_badge(&badge, client_cert, ans_name)
    }

    async fn handle_dns_error(
        &self,
        error: DnsError,
        fqdn: &Fqdn,
        version: &Version,
        cert: &CertIdentity,
        ans_name: &AnsName,
    ) -> VerificationOutcome {
        // ANS-6 §9.1/§6.6: NXDOMAIN is determinate — possibly post-revocation.
        // Reject without consulting the cache.
        if !error.is_unavailable() {
            if let Some(cache) = &self.cache {
                cache.invalidate_fqdn(fqdn).await;
            }
            return VerificationOutcome::DnsError(error);
        }
        match self.failure_policy {
            FailurePolicy::FailClosed => VerificationOutcome::DnsError(error),
            FailurePolicy::FailOpenWithCache { max_staleness } => {
                if let Some(cache) = &self.cache
                    && let Some(cached) = cache.get_by_fqdn_version_allow_stale(fqdn, version).await
                    && cached.fetched_at.elapsed() < max_staleness
                {
                    return self.verify_client_against_badge(&cached.badge, cert, ans_name);
                }
                VerificationOutcome::DnsError(error)
            }
        }
    }

    async fn handle_tlog_error(
        &self,
        error: TlogError,
        fqdn: &Fqdn,
        version: &Version,
        cert: &CertIdentity,
        ans_name: &AnsName,
    ) -> VerificationOutcome {
        if !error.is_unavailable() {
            if let Some(cache) = &self.cache {
                cache.invalidate_fqdn(fqdn).await;
            }
            return VerificationOutcome::TlogError(error);
        }
        match self.failure_policy {
            FailurePolicy::FailClosed => VerificationOutcome::TlogError(error),
            FailurePolicy::FailOpenWithCache { max_staleness } => {
                if let Some(cache) = &self.cache
                    && let Some(cached) = cache.get_by_fqdn_version_allow_stale(fqdn, version).await
                    && cached.fetched_at.elapsed() < max_staleness
                {
                    return self.verify_client_against_badge(&cached.badge, cert, ans_name);
                }
                VerificationOutcome::TlogError(error)
            }
        }
    }
}

/// Builder for `ClientVerifier`.
#[derive(Default)]
pub struct ClientVerifierBuilder {
    dns_resolver: Option<Arc<dyn DnsResolver>>,
    tlog_client: Option<Arc<dyn TransparencyLogClient>>,
    cache: Option<Arc<BadgeCache>>,
    failure_policy: FailurePolicy,
    trusted_ra_domains: Option<HashSet<String>>,
}

impl fmt::Debug for ClientVerifierBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientVerifierBuilder")
            .field("failure_policy", &self.failure_policy)
            .field("has_dns_resolver", &self.dns_resolver.is_some())
            .field("has_tlog_client", &self.tlog_client.is_some())
            .field("has_cache", &self.cache.is_some())
            .finish_non_exhaustive()
    }
}

impl ClientVerifierBuilder {
    /// Set a custom DNS resolver.
    pub fn dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    /// Set a custom transparency log client.
    pub fn tlog_client(mut self, client: Arc<dyn TransparencyLogClient>) -> Self {
        self.tlog_client = Some(client);
        self
    }

    /// Enable caching with default configuration.
    pub fn with_cache(mut self) -> Self {
        self.cache = Some(Arc::new(BadgeCache::with_defaults()));
        self
    }

    /// Enable caching with custom configuration.
    pub fn with_cache_config(mut self, config: CacheConfig) -> Self {
        self.cache = Some(Arc::new(BadgeCache::new(config)));
        self
    }

    /// Use an existing cache.
    pub fn cache(mut self, cache: Arc<BadgeCache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Set the failure policy.
    pub fn failure_policy(mut self, policy: FailurePolicy) -> Self {
        self.failure_policy = policy;
        self
    }

    /// Restrict badge URL fetches to a set of trusted RA domains.
    ///
    /// When configured, badge URLs discovered via DNS TXT records will be
    /// validated against this set before any HTTP request is made. URLs
    /// pointing to hosts not in the set are rejected with
    /// `TlogError::UntrustedDomain`.
    ///
    /// Required: an absent or empty allowlist makes [`Self::build`] fail.
    pub fn trusted_ra_domains(
        mut self,
        domains: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.trusted_ra_domains = Some(
            domains
                .into_iter()
                .map(|domain| domain.into().to_ascii_lowercase())
                .collect(),
        );
        self
    }

    /// Build the verifier.
    pub async fn build(self) -> AnsResult<ClientVerifier> {
        validate_badge_configuration(
            self.trusted_ra_domains.as_ref(),
            self.cache.as_deref().map(BadgeCache::config),
            self.failure_policy,
        )?;
        let dns_resolver = match self.dns_resolver {
            Some(r) => r,
            None => Arc::new(
                HickoryDnsResolver::new()
                    .await
                    .map_err(|e| AnsError::Dns(DnsError::ResolverError(e.to_string())))?,
            ),
        };

        let tlog_client = self
            .tlog_client
            .unwrap_or_else(|| Arc::new(HttpTransparencyLogClient::new()));

        Ok(ClientVerifier {
            dns_resolver,
            tlog_client,
            cache: self.cache,
            failure_policy: self.failure_policy,
            trusted_ra_domains: self.trusted_ra_domains,
        })
    }
}

/// High-level ANS verifier combining server and client verification.
pub struct AnsVerifier {
    server_verifier: ServerVerifier,
    client_verifier: ClientVerifier,
    #[cfg(feature = "rustls")]
    private_ca_pem: Option<Vec<u8>>,
    #[cfg(feature = "scitt")]
    scitt_config: Option<ScittConfig>,
    #[cfg(feature = "scitt")]
    scitt_key_store: Option<Arc<crate::scitt::RefreshableKeyStore>>,
    #[cfg(feature = "scitt")]
    scitt_verification_cache: Option<Arc<crate::scitt::ScittVerificationCache>>,
}

impl fmt::Debug for AnsVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let builder = &mut f.debug_struct("AnsVerifier");
        builder
            .field("server_verifier", &self.server_verifier)
            .field("client_verifier", &self.client_verifier);
        #[cfg(feature = "scitt")]
        builder.field("has_scitt_config", &self.scitt_config.is_some());
        #[cfg(feature = "scitt")]
        builder.field(
            "has_scitt_verification_cache",
            &self.scitt_verification_cache.is_some(),
        );
        builder.finish_non_exhaustive()
    }
}

impl AnsVerifier {
    /// Create a verifier trusting the given TL domains for HTTPS badge fetches.
    ///
    /// The allowlist must come from application configuration, never the DNS
    /// records being verified. An empty list is a configuration error.
    pub async fn new(
        trusted_ra_domains: impl IntoIterator<Item = impl Into<String>>,
    ) -> AnsResult<Self> {
        Self::builder()
            .trusted_ra_domains(trusted_ra_domains)
            .build()
            .await
    }

    /// Create a builder for custom configuration.
    pub fn builder() -> AnsVerifierBuilder {
        AnsVerifierBuilder::default()
    }

    /// Verify an agent server (client-side verification).
    pub async fn verify_server(
        &self,
        fqdn: impl AsRef<str>,
        server_cert: &CertIdentity,
    ) -> VerificationOutcome {
        let fqdn = match Fqdn::new(fqdn.as_ref()) {
            Ok(f) => f,
            Err(e) => return VerificationOutcome::server_host_error(e),
        };
        self.server_verifier.verify(&fqdn, server_cert).await
    }

    /// Verify an mTLS client (server-side verification).
    pub async fn verify_client(&self, client_cert: &CertIdentity) -> VerificationOutcome {
        self.client_verifier.verify(client_cert).await
    }

    /// Pre-fetch a badge for caching (before TLS connection).
    pub async fn prefetch(&self, fqdn: impl AsRef<str>) -> AnsResult<Badge> {
        let fqdn = match Fqdn::new(fqdn.as_ref()) {
            Ok(host) => host,
            Err(error) => return VerificationOutcome::server_host_error(error).into_result(),
        };
        self.server_verifier.prefetch(&fqdn).await
    }

    /// Create a rustls [`AnsClientCertVerifier`](crate::AnsClientCertVerifier) for server-side mTLS.
    ///
    /// Requires `private_ca_pem` to have been set on the builder.
    /// Returns a verifier that validates client certificate chains against the ANS Private CA.
    /// Client certificates are **required**.
    #[cfg(feature = "rustls")]
    pub fn client_cert_verifier(&self) -> AnsResult<crate::AnsClientCertVerifier> {
        let pem = self.private_ca_pem.as_ref().ok_or_else(|| {
            AnsError::Verification(VerificationError::Configuration(
                "private_ca_pem is required for client_cert_verifier".into(),
            ))
        })?;
        crate::AnsClientCertVerifier::from_pem(pem).map_err(|e| {
            AnsError::Verification(VerificationError::Configuration(format!(
                "Failed to build client cert verifier: {e}"
            )))
        })
    }

    /// Create a rustls [`AnsClientCertVerifier`](crate::AnsClientCertVerifier) that allows optional client certs.
    ///
    /// Requires `private_ca_pem` to have been set on the builder.
    /// Use this when the server should accept both authenticated and unauthenticated clients.
    #[cfg(feature = "rustls")]
    pub fn client_cert_verifier_optional(&self) -> AnsResult<crate::AnsClientCertVerifier> {
        let pem = self.private_ca_pem.as_ref().ok_or_else(|| {
            AnsError::Verification(VerificationError::Configuration(
                "private_ca_pem is required for client_cert_verifier_optional".into(),
            ))
        })?;
        crate::AnsClientCertVerifier::from_pem_optional(pem).map_err(|e| {
            AnsError::Verification(VerificationError::Configuration(format!(
                "Failed to build optional client cert verifier: {e}"
            )))
        })
    }

    /// Create a rustls [`AnsServerCertVerifier`](crate::AnsServerCertVerifier) for a specific badge fingerprint.
    ///
    /// Typically called after [`prefetch()`](Self::prefetch) to get the expected fingerprint
    /// from the badge's `attestations.server_cert.fingerprint` field.
    #[cfg(feature = "rustls")]
    pub fn server_cert_verifier(
        &self,
        fingerprint: &CertFingerprint,
    ) -> AnsResult<crate::AnsServerCertVerifier> {
        crate::AnsServerCertVerifier::new(fingerprint.clone()).map_err(|e| {
            AnsError::Verification(VerificationError::Configuration(format!(
                "Failed to build server cert verifier: {e}"
            )))
        })
    }

    /// Verify an agent server with SCITT artifacts from HTTP headers.
    ///
    /// This implements the SCITT verification flow:
    /// 1. If SCITT headers are present, verify status token signature + expiry + cert fingerprint
    /// 2. If receipt is also present, verify its signature, Merkle proof, and peer binding
    /// 3. If headers are absent, fall back to badge-based verification (per `ScittTierPolicy`)
    /// 4. Enforce the configured DANE policy, including SCITT and badge cache hits
    ///
    /// **Present headers are final**: if SCITT headers are present but
    /// invalid/expired/corrupt, the result is a hard reject — badge
    /// verification is never used as fallback. This prevents MITM downgrade.
    ///
    /// If `scitt_config` was not set on the builder, falls through to
    /// badge-based `verify_server`.
    #[cfg(feature = "scitt")]
    pub async fn verify_server_with_scitt(
        &self,
        fqdn: impl AsRef<str>,
        server_cert: &CertIdentity,
        headers: &crate::scitt::ScittHeaders,
    ) -> VerificationOutcome {
        let fqdn = match Fqdn::new(fqdn.as_ref()) {
            Ok(host) => host,
            Err(error) => return VerificationOutcome::server_host_error(error),
        };
        self.verify_with_scitt(ScittPeer::Server(&fqdn), server_cert, headers)
            .await
    }

    /// Verify an mTLS client using identity certificate fingerprints and SCITT evidence.
    #[cfg(feature = "scitt")]
    pub async fn verify_client_with_scitt(
        &self,
        client_cert: &CertIdentity,
        headers: &crate::scitt::ScittHeaders,
    ) -> VerificationOutcome {
        self.verify_with_scitt(ScittPeer::Client, client_cert, headers)
            .await
    }

    #[cfg(feature = "scitt")]
    async fn verify_badge(&self, peer: ScittPeer<'_>, cert: &CertIdentity) -> VerificationOutcome {
        match peer {
            ScittPeer::Server(host) => self.server_verifier.verify(host, cert).await,
            ScittPeer::Client => self.client_verifier.verify(cert).await,
        }
    }

    #[cfg(feature = "scitt")]
    async fn verify_with_scitt(
        &self,
        peer: ScittPeer<'_>,
        cert: &CertIdentity,
        headers: &crate::scitt::ScittHeaders,
    ) -> VerificationOutcome {
        let (Some(config), Some(key_store)) = (&self.scitt_config, &self.scitt_key_store) else {
            return self.verify_badge(peer, cert).await;
        };
        match (&headers.receipt, &headers.status_token) {
            (None, None) => {
                return if config.tier_policy.allows_badge_fallback() {
                    self.verify_badge(peer, cert).await
                } else {
                    VerificationOutcome::ScittError(crate::scitt::ScittError::MissingTokenField(
                        "No SCITT headers present and RequireScitt policy is active".into(),
                    ))
                };
            }
            (Some(_), None) | (None, Some(_)) => {
                return self
                    .verify_partial_scitt(cert, headers, key_store, config, peer)
                    .await;
            }
            (Some(_), Some(_)) => {}
        }

        let badge = if config.tier_policy.badge_first() {
            let outcome = self.verify_badge(peer, cert).await;
            if !outcome.is_success() {
                return outcome;
            }
            outcome.badge().cloned()
        } else {
            None
        };
        let mut outcome = Self::try_scitt_verification(
            cert,
            headers,
            key_store,
            config,
            peer,
            self.scitt_verification_cache.as_deref(),
        )
        .await
        .unwrap_or_else(|| {
            VerificationOutcome::ScittError(crate::scitt::ScittError::MissingTokenField(
                "SCITT headers present without a status token".into(),
            ))
        });
        if let VerificationOutcome::ScittVerified {
            badge: verified_badge,
            ..
        } = &mut outcome
        {
            *verified_badge = badge;
        }
        // Badge verification already enforces DANE; a SCITT-only result still needs it.
        match peer {
            ScittPeer::Server(host) if !config.tier_policy.badge_first() => {
                self.server_verifier.enforce_dane(host, cert, outcome).await
            }
            ScittPeer::Server(_) | ScittPeer::Client => outcome,
        }
    }

    /// Missing evidence may use the badge tier, but present evidence must
    /// still verify and agree with the live registration (ANS-6 §9.7).
    #[cfg(feature = "scitt")]
    async fn verify_partial_scitt(
        &self,
        cert: &CertIdentity,
        headers: &crate::scitt::ScittHeaders,
        key_store: &Arc<crate::scitt::RefreshableKeyStore>,
        config: &ScittConfig,
        peer: ScittPeer<'_>,
    ) -> VerificationOutcome {
        let token = if headers.status_token.is_some() {
            match Self::try_scitt_verification(
                cert,
                headers,
                key_store,
                config,
                peer,
                self.scitt_verification_cache.as_deref(),
            )
            .await
            {
                Some(VerificationOutcome::ScittVerified { status_token, .. }) => Some(status_token),
                Some(outcome) => return outcome,
                None => {
                    return VerificationOutcome::ScittError(
                        crate::scitt::ScittError::MissingArtifact("X-ANS-Status-Token"),
                    );
                }
            }
        } else {
            None
        };

        let receipt = if let Some(bytes) = headers.receipt.as_ref() {
            match Self::verify_receipt_with_refresh(
                bytes,
                key_store,
                self.scitt_verification_cache.as_deref(),
            )
            .await
            {
                Ok((receipt, _)) => Some(receipt),
                Err(error) => return VerificationOutcome::ScittError(error),
            }
        } else {
            None
        };

        if !config.tier_policy.allows_badge_fallback() {
            return VerificationOutcome::ScittError(crate::scitt::ScittError::MissingArtifact(
                if headers.status_token.is_none() {
                    "X-ANS-Status-Token"
                } else {
                    "X-SCITT-Receipt"
                },
            ));
        }

        let outcome = self.verify_badge(peer, cert).await;
        if !outcome.is_success() {
            return outcome;
        }
        let Some(badge) = outcome.badge() else {
            return outcome;
        };
        if let Some(token) = token
            && let Err(error) = crate::scitt::bind_status_to_badge(&token.payload, badge)
        {
            return VerificationOutcome::ScittError(error);
        }
        if let Some(receipt) = receipt {
            let expected_host = peer.dialed_host().or_else(|| cert.fqdn());
            if let Err(error) = crate::scitt::bind_receipt_to_badge(&receipt, badge, expected_host)
            {
                return VerificationOutcome::ScittError(error);
            }
        }
        outcome
    }

    #[cfg(feature = "scitt")]
    async fn verify_receipt_with_refresh(
        bytes: &[u8],
        key_store: &crate::scitt::RefreshableKeyStore,
        cache: Option<&crate::scitt::ScittVerificationCache>,
    ) -> Result<(Arc<crate::scitt::VerifiedReceipt>, [u8; 32]), crate::scitt::ScittError> {
        let mut snapshot = key_store.current_snapshot().await;
        let mut hash = snapshot.artifact_cache_key(bytes);
        if let Some(cache) = cache
            && let Some(receipt) = cache.get_verified_receipt(&hash).await
        {
            return Ok((receipt, hash));
        }
        let mut result = crate::scitt::verify_receipt(bytes, &snapshot);
        if matches!(result, Err(crate::scitt::ScittError::UnknownKeyId(_))) {
            match key_store.refresh_if_cooldown_elapsed().await {
                Ok(true) => {
                    snapshot = key_store.current_snapshot().await;
                    hash = snapshot.artifact_cache_key(bytes);
                    result = crate::scitt::verify_receipt(bytes, &snapshot);
                }
                Ok(false) => {}
                Err(error) => tracing::warn!(%error, "Receipt key refresh failed"),
            }
        }
        let receipt = Arc::new(result?);
        if let Some(cache) = cache {
            cache.insert_verified_receipt(hash, receipt.clone()).await;
        }
        Ok((receipt, hash))
    }

    /// Attempt SCITT verification from headers. Returns `None` if no status token.
    ///
    /// Uses a two-layer caching strategy to avoid redundant cryptographic work:
    /// - **Layer 2**: Full outcome cache keyed by `(cert_fp, token_hash, receipt_hash?)`.
    ///   A hit returns immediately with zero crypto.
    /// - **Layer 1**: Content-addressed token and receipt caches. A hit skips
    ///   ECDSA signature verification (~1ms saved per hit).
    ///
    /// On [`UnknownKeyId`](crate::scitt::ScittError::UnknownKeyId), triggers
    /// an on-demand key refresh (respects cooldown) and retries once. This
    /// handles key rotations between periodic refresh cycles without allowing
    /// amplification attacks from garbage `kid` values.
    ///
    /// Only successful verifications are cached. Errors are never stored.
    ///
    /// The peer selects the certificate role and anchors server verification
    /// to the dialed host. These bindings are checked on cache hits too.
    #[cfg(feature = "scitt")]
    #[allow(clippy::too_many_lines)] // verification + caching flow reads best as a single method
    async fn try_scitt_verification(
        cert: &CertIdentity,
        headers: &crate::scitt::ScittHeaders,
        key_store: &Arc<crate::scitt::RefreshableKeyStore>,
        config: &ScittConfig,
        peer: ScittPeer<'_>,
        mut cache: Option<&crate::scitt::ScittVerificationCache>,
    ) -> Option<VerificationOutcome> {
        let token_bytes = headers.status_token.as_ref()?;

        // Cache hits vouch for bytes under this exact trust configuration.
        let mut snapshot = key_store.current_snapshot().await;
        let token_hash = snapshot.artifact_cache_key(token_bytes);
        let receipt_hash = headers
            .receipt
            .as_ref()
            .map(|b| snapshot.artifact_cache_key(b));

        // ── Layer 2: Full outcome cache ─────────────────────────────────
        if let Some(cache) = cache
            && let Some(outcome) = cache
                .get_outcome(cert.fingerprint(), &token_hash, receipt_hash.as_ref())
                .await
        {
            tracing::debug!("SCITT verification cache hit (Layer 2 — full outcome)");
            if let Some(e) =
                Self::check_scitt_certificate(cert, &outcome.verified_token.payload, peer)
            {
                return Some(e);
            }
            return Some(VerificationOutcome::ScittVerified {
                status_token: (*outcome.verified_token).clone(),
                tier: outcome.tier,
                matched_fingerprint: outcome.matched_fingerprint.clone(),
                badge: None,
            });
        }

        // ── Layer 1: Token verification cache ───────────────────────────
        let verified_token = if let Some(cached_token) = match cache {
            Some(c) => c.get_verified_token(&token_hash).await,
            None => None,
        } {
            tracing::debug!("SCITT token cache hit (Layer 1 — skipping ECDSA)");
            (*cached_token).clone()
        } else {
            // Full COSE signature verification
            let first_result = crate::scitt::verify_status_token(
                token_bytes,
                &snapshot,
                config.clock_skew_tolerance,
            );

            // On UnknownKeyId: attempt on-demand refresh (respects cooldown) and retry once
            let vt = match first_result {
                Err(original_err @ crate::scitt::ScittError::UnknownKeyId(_)) => {
                    let refreshed = match key_store.refresh_if_cooldown_elapsed().await {
                        Ok(did_refresh) => did_refresh,
                        Err(refresh_err) => {
                            tracing::warn!(error = %refresh_err, "On-demand key refresh failed");
                            false
                        }
                    };

                    if refreshed {
                        snapshot = key_store.current_snapshot().await;
                        // The lookup hashes belong to the earlier snapshot.
                        // Refill under the new scope on the next request.
                        cache = None;
                        match crate::scitt::verify_status_token(
                            token_bytes,
                            &snapshot,
                            config.clock_skew_tolerance,
                        ) {
                            Ok(vt) => vt,
                            Err(e) => return Some(VerificationOutcome::ScittError(e)),
                        }
                    } else {
                        return Some(VerificationOutcome::ScittError(original_err));
                    }
                }
                Ok(vt) => vt,
                Err(e) => return Some(VerificationOutcome::ScittError(e)),
            };

            // Store in Layer 1 token cache
            if let Some(cache) = cache {
                cache
                    .insert_verified_token(token_hash, Arc::new(vt.clone()))
                    .await;
            }

            vt
        };

        // Certificate role and peer names are checked on cache hits too.
        if let Some(e) = Self::check_scitt_certificate(cert, &verified_token.payload, peer) {
            return Some(e);
        }

        // ── Receipt verification (Layer 1 cached) ──────────────────────
        let tier = if let Some(receipt_bytes) = &headers.receipt {
            let (receipt, verified_hash) =
                match Self::verify_receipt_with_refresh(receipt_bytes, key_store, cache).await {
                    Ok(verified) => verified,
                    Err(error) => return Some(VerificationOutcome::ScittError(error)),
                };
            // A refreshed trust scope must not populate the old outcome-cache key.
            if Some(verified_hash) != receipt_hash {
                cache = None;
            }
            let expected_host = peer.dialed_host().or_else(|| cert.fqdn());
            if let Err(e) = crate::scitt::bind_receipt_to_status(
                &receipt,
                &verified_token.payload,
                expected_host,
            ) {
                return Some(VerificationOutcome::ScittError(e));
            }
            ans_types::VerificationTier::FullScitt
        } else {
            ans_types::VerificationTier::StatusTokenVerified
        };

        // ── Store in Layer 2 outcome cache ──────────────────────────────
        if let Some(cache) = cache {
            cache
                .insert_outcome(
                    cert.fingerprint(),
                    &token_hash,
                    receipt_hash.as_ref(),
                    crate::scitt::CachedScittOutcome {
                        verified_token: Arc::new(verified_token.clone()),
                        tier,
                        matched_fingerprint: cert.fingerprint().clone(),
                        exp: verified_token.payload.exp,
                    },
                )
                .await;
        }

        Some(VerificationOutcome::ScittVerified {
            status_token: verified_token,
            tier,
            matched_fingerprint: cert.fingerprint().clone(),
            badge: None,
        })
    }

    #[cfg(feature = "scitt")]
    fn check_scitt_certificate(
        cert: &CertIdentity,
        payload: &ans_types::StatusTokenPayload,
        peer: ScittPeer<'_>,
    ) -> Option<VerificationOutcome> {
        let is_server = matches!(peer, ScittPeer::Server(_));
        let dialed_host = peer.dialed_host();
        let matches = if is_server {
            crate::scitt::matches_server_cert(payload, cert.fingerprint())
        } else {
            crate::scitt::matches_identity_cert(payload, cert.fingerprint())
        };
        if !matches {
            return Some(VerificationOutcome::ScittError(
                crate::scitt::ScittError::MissingTokenField(format!(
                    "Certificate fingerprint {} not found in status token's {} cert list",
                    cert.fingerprint(),
                    if is_server { "server" } else { "identity" },
                )),
            ));
        }
        if !is_server {
            let Some(name) = cert.ans_name() else {
                return Some(VerificationOutcome::CertError(CryptoError::NoUriSan));
            };
            if !name
                .to_string()
                .eq_ignore_ascii_case(&payload.ans_name.to_string())
            {
                return Some(VerificationOutcome::ScittError(
                    crate::scitt::ScittError::IdentityBinding(
                        "client URI SAN does not match status token ansName".into(),
                    ),
                ));
            }
            if !cert
                .fqdn()
                .is_some_and(|host| host.eq_ignore_ascii_case(payload.ans_name.fqdn().as_str()))
            {
                return Some(VerificationOutcome::ScittError(
                    crate::scitt::ScittError::IdentityBinding(
                        "client DNS name does not match status token ansName host".into(),
                    ),
                ));
            }
        }
        Self::check_dialed_host(payload, dialed_host)
    }

    /// ANS-6 §5.2: for server verification, the status token's `ansName`
    /// host must equal the host the caller resolved and dialed — the
    /// artifacts alone verify a consistent story, not the right peer.
    ///
    /// Returns `Some(rejection)` on mismatch, `None` when the check passes
    /// or no dialed host applies (client verification).
    #[cfg(feature = "scitt")]
    fn check_dialed_host(
        payload: &ans_types::StatusTokenPayload,
        dialed_host: Option<&str>,
    ) -> Option<VerificationOutcome> {
        let dialed = dialed_host?;
        let token_host = payload.ans_name.fqdn().as_str();
        if !token_host.eq_ignore_ascii_case(dialed) {
            tracing::error!(
                dialed = %dialed,
                token = %token_host,
                "Status token host does not match the dialed host"
            );
            return Some(VerificationOutcome::ScittError(
                crate::scitt::ScittError::HostMismatch {
                    expected: dialed.to_string(),
                    actual: token_host.to_string(),
                },
            ));
        }
        None
    }
}

/// Builder for `AnsVerifier`.
#[derive(Default)]
pub struct AnsVerifierBuilder {
    dns_resolver: Option<Arc<dyn DnsResolver>>,
    dns_config: Option<DnsResolverConfig>,
    dns_nameservers: Option<Vec<std::net::Ipv4Addr>>,
    tlog_client: Option<Arc<dyn TransparencyLogClient>>,
    cache_config: Option<CacheConfig>,
    failure_policy: FailurePolicy,
    dane_policy: DanePolicy,
    dane_port: Option<u16>,
    trusted_ra_domains: Option<HashSet<String>>,
    #[cfg(feature = "rustls")]
    private_ca_pem: Option<Vec<u8>>,
    #[cfg(feature = "scitt")]
    scitt_config: Option<ScittConfig>,
    #[cfg(feature = "scitt")]
    scitt_key_store: Option<Arc<crate::scitt::RefreshableKeyStore>>,
    #[cfg(feature = "scitt")]
    scitt_verification_cache: Option<Arc<crate::scitt::ScittVerificationCache>>,
}

impl fmt::Debug for AnsVerifierBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let builder = &mut f.debug_struct("AnsVerifierBuilder");
        builder
            .field("dns_config", &self.dns_config)
            .field("failure_policy", &self.failure_policy)
            .field("dane_policy", &self.dane_policy)
            .field("dane_port", &self.dane_port)
            .field("has_dns_resolver", &self.dns_resolver.is_some())
            .field("has_tlog_client", &self.tlog_client.is_some())
            .field("has_cache_config", &self.cache_config.is_some());
        #[cfg(feature = "scitt")]
        builder
            .field("has_scitt_config", &self.scitt_config.is_some())
            .field("has_scitt_key_store", &self.scitt_key_store.is_some());
        builder.finish_non_exhaustive()
    }
}

impl AnsVerifierBuilder {
    /// Set a custom DNS resolver.
    pub fn dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    /// Use a preset DNS resolver configuration (Cloudflare, Google, etc.).
    ///
    /// # Example
    /// ```rust,no_run
    /// use ans_verify::{AnsVerifier, DnsResolverConfig};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let verifier = AnsVerifier::builder()
    ///     .trusted_ra_domains(["transparency.ans.godaddy.com"])
    ///     .dns_preset(DnsResolverConfig::CloudflareTls)
    ///     .build()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn dns_preset(mut self, preset: DnsResolverConfig) -> Self {
        self.dns_config = Some(preset);
        self
    }

    /// Use Cloudflare DNS (1.1.1.1).
    pub fn dns_cloudflare(self) -> Self {
        self.dns_preset(DnsResolverConfig::Cloudflare)
    }

    /// Use Cloudflare DNS over TLS.
    pub fn dns_cloudflare_tls(self) -> Self {
        self.dns_preset(DnsResolverConfig::CloudflareTls)
    }

    /// Use Google Public DNS (8.8.8.8).
    pub fn dns_google(self) -> Self {
        self.dns_preset(DnsResolverConfig::Google)
    }

    /// Use Google DNS over TLS.
    pub fn dns_google_tls(self) -> Self {
        self.dns_preset(DnsResolverConfig::GoogleTls)
    }

    /// Use Quad9 DNS (9.9.9.9).
    pub fn dns_quad9(self) -> Self {
        self.dns_preset(DnsResolverConfig::Quad9)
    }

    /// Use custom DNS nameservers.
    ///
    /// # Example
    /// ```rust,no_run
    /// use ans_verify::AnsVerifier;
    /// use std::net::Ipv4Addr;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let verifier = AnsVerifier::builder()
    ///     .trusted_ra_domains(["transparency.ans.godaddy.com"])
    ///     .dns_nameservers(&[
    ///         Ipv4Addr::new(1, 1, 1, 1),
    ///         Ipv4Addr::new(8, 8, 8, 8),
    ///     ])
    ///     .build()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn dns_nameservers(mut self, nameservers: &[std::net::Ipv4Addr]) -> Self {
        self.dns_nameservers = Some(nameservers.to_vec());
        self
    }

    /// Set a custom transparency log client.
    pub fn tlog_client(mut self, client: Arc<dyn TransparencyLogClient>) -> Self {
        self.tlog_client = Some(client);
        self
    }

    /// Enable caching with default configuration.
    pub fn with_caching(mut self) -> Self {
        self.cache_config = Some(CacheConfig::default());
        #[cfg(feature = "scitt")]
        if self.scitt_verification_cache.is_none() {
            self.scitt_verification_cache = Some(Arc::new(
                crate::scitt::ScittVerificationCache::with_defaults(),
            ));
        }
        self
    }

    /// Enable caching with custom configuration.
    pub fn with_cache_config(mut self, config: CacheConfig) -> Self {
        self.cache_config = Some(config);
        self
    }

    /// Set the failure policy.
    pub fn failure_policy(mut self, policy: FailurePolicy) -> Self {
        self.failure_policy = policy;
        self
    }

    /// Set the DANE/TLSA verification policy.
    ///
    /// - `DanePolicy::Disabled`: Skip DANE verification entirely (default)
    /// - `DanePolicy::ValidateIfPresent`: Verify TLSA if records exist, skip if not
    /// - `DanePolicy::Required`: Require TLSA records to exist and match
    pub fn dane_policy(mut self, policy: DanePolicy) -> Self {
        self.dane_policy = policy;
        self
    }

    /// Enable DANE verification if TLSA records are present.
    pub fn with_dane_if_present(mut self) -> Self {
        self.dane_policy = DanePolicy::ValidateIfPresent;
        self
    }

    /// Require DANE verification (fail if no TLSA records).
    pub fn require_dane(mut self) -> Self {
        self.dane_policy = DanePolicy::Required;
        self
    }

    /// Set the port for TLSA lookups (default: 443).
    pub fn dane_port(mut self, port: u16) -> Self {
        self.dane_port = Some(port);
        self
    }

    /// Restrict badge URL fetches to a set of trusted RA domains.
    ///
    /// When configured, badge URLs discovered via DNS TXT records will be
    /// validated against this set before any HTTP request is made.
    /// Required unless the verifier is configured with `RequireScitt`.
    pub fn trusted_ra_domains(
        mut self,
        domains: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.trusted_ra_domains = Some(
            domains
                .into_iter()
                .map(|domain| domain.into().to_ascii_lowercase())
                .collect(),
        );
        self
    }

    /// Set the ANS Private CA certificate (PEM-encoded).
    ///
    /// Required for mTLS client verification. The Private CA is used during
    /// the TLS handshake to validate that client certificates chain to the
    /// ANS Private CA. Different environments (OTE, PROD) use different CAs.
    ///
    /// The PEM bytes are typically loaded from configuration, not hardcoded.
    #[cfg(feature = "rustls")]
    pub fn private_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.private_ca_pem = Some(pem.into());
        self
    }

    /// Enable SCITT verification with the given configuration.
    ///
    /// When set, the `verify_server_with_scitt` and `verify_client_with_scitt`
    /// methods become available on the resulting `AnsVerifier`.
    #[cfg(feature = "scitt")]
    pub fn scitt_config(mut self, config: ScittConfig) -> Self {
        self.scitt_config = Some(config);
        self
    }

    /// Pre-configure SCITT root keys (static, no refresh).
    ///
    /// Use this for tests or offline environments where root keys are known
    /// ahead of time. The keys are wrapped in a static
    /// [`RefreshableKeyStore`](crate::scitt::RefreshableKeyStore) with no
    /// refresh capability.
    ///
    /// For production use with automatic key refresh, use
    /// [`scitt_refreshable_key_store`](Self::scitt_refreshable_key_store).
    #[cfg(feature = "scitt")]
    #[allow(clippy::needless_pass_by_value)] // Arc param is intentional public API
    pub fn scitt_key_store(mut self, key_store: Arc<crate::scitt::ScittKeyStore>) -> Self {
        self.scitt_key_store = Some(Arc::new(crate::scitt::RefreshableKeyStore::from_static(
            (*key_store).clone(),
        )));
        self
    }

    /// Configure a refreshable SCITT root key store with periodic and
    /// on-demand refresh support.
    ///
    /// Use this for production environments. See
    /// [`RefreshableKeyStore`](crate::scitt::RefreshableKeyStore) for details
    /// on refresh behavior and anti-amplification cooldown.
    #[cfg(feature = "scitt")]
    pub fn scitt_refreshable_key_store(
        mut self,
        key_store: Arc<crate::scitt::RefreshableKeyStore>,
    ) -> Self {
        self.scitt_key_store = Some(key_store);
        self
    }

    /// Configure a custom SCITT verification cache.
    ///
    /// Overrides the default cache created by
    /// [`with_caching`](Self::with_caching). Use this when you need
    /// custom cache sizing.
    #[cfg(feature = "scitt")]
    pub fn with_scitt_verification_cache(
        mut self,
        cache: crate::scitt::ScittVerificationCache,
    ) -> Self {
        self.scitt_verification_cache = Some(Arc::new(cache));
        self
    }

    /// Build the verifier.
    ///
    /// # Errors
    ///
    /// Returns [`VerificationError::Configuration`] if `scitt_config` is set
    /// without a key store. Use [`scitt_key_store`](Self::scitt_key_store) or
    /// [`scitt_refreshable_key_store`](Self::scitt_refreshable_key_store) to
    /// provide one.
    pub async fn build(self) -> AnsResult<AnsVerifier> {
        // Validate SCITT configuration: config requires a key store.
        #[cfg(feature = "scitt")]
        if self.scitt_config.is_some() && self.scitt_key_store.is_none() {
            return Err(AnsError::Verification(VerificationError::Configuration(
                "scitt_config requires a key store — call scitt_key_store() or \
                 scitt_refreshable_key_store() on the builder"
                    .to_string(),
            )));
        }

        #[cfg(feature = "scitt")]
        let badge_enabled = self
            .scitt_config
            .as_ref()
            .is_none_or(|config| config.tier_policy.allows_badge_fallback());
        #[cfg(not(feature = "scitt"))]
        let badge_enabled = true;
        if badge_enabled {
            validate_badge_configuration(
                self.trusted_ra_domains.as_ref(),
                self.cache_config.as_ref(),
                self.failure_policy,
            )?;
        }

        // Determine DNS resolver: custom > nameservers > preset > default
        let dns_resolver: Arc<dyn DnsResolver> = if let Some(r) = self.dns_resolver {
            r
        } else if let Some(nameservers) = self.dns_nameservers {
            Arc::new(
                HickoryDnsResolver::with_nameservers(&nameservers)
                    .await
                    .map_err(|e| AnsError::Dns(DnsError::ResolverError(e.to_string())))?,
            )
        } else if let Some(preset) = self.dns_config {
            Arc::new(
                HickoryDnsResolver::with_preset(preset)
                    .await
                    .map_err(|e| AnsError::Dns(DnsError::ResolverError(e.to_string())))?,
            )
        } else {
            Arc::new(
                HickoryDnsResolver::new()
                    .await
                    .map_err(|e| AnsError::Dns(DnsError::ResolverError(e.to_string())))?,
            )
        };

        let tlog_client: Arc<dyn TransparencyLogClient> = self
            .tlog_client
            .unwrap_or_else(|| Arc::new(HttpTransparencyLogClient::new()));

        let cache = self.cache_config.map(|c| Arc::new(BadgeCache::new(c)));
        let dane_port = self.dane_port.unwrap_or(443);

        let server_verifier = ServerVerifier {
            dns_resolver: dns_resolver.clone(),
            tlog_client: tlog_client.clone(),
            cache: cache.clone(),
            failure_policy: self.failure_policy,
            dane_policy: self.dane_policy,
            dane_port,
            trusted_ra_domains: self.trusted_ra_domains.clone(),
        };

        let client_verifier = ClientVerifier {
            dns_resolver,
            tlog_client,
            cache,
            failure_policy: self.failure_policy,
            trusted_ra_domains: self.trusted_ra_domains,
        };

        Ok(AnsVerifier {
            server_verifier,
            client_verifier,
            #[cfg(feature = "rustls")]
            private_ca_pem: self.private_ca_pem,
            #[cfg(feature = "scitt")]
            scitt_config: self.scitt_config,
            #[cfg(feature = "scitt")]
            scitt_key_store: self.scitt_key_store,
            #[cfg(feature = "scitt")]
            scitt_verification_cache: self.scitt_verification_cache,
        })
    }
}

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::MockDnsResolver;
    use crate::tlog::MockTransparencyLogClient;
    use jiff::Timestamp;
    use uuid::Uuid;

    // Compile-time thread safety proof — fails compilation if any field
    // breaks Send/Sync (e.g., Rc, RefCell added to a struct).
    const fn _assert_send_sync<T: Send + Sync>() {}
    const _: () = _assert_send_sync::<ServerVerifier>();
    const _: () = _assert_send_sync::<ClientVerifier>();
    const _: () = _assert_send_sync::<AnsVerifier>();
    const _: () = _assert_send_sync::<BadgeCache>();

    fn create_test_badge(host: &str, version: &str, server_fp: &str, identity_fp: &str) -> Badge {
        serde_json::from_value(serde_json::json!({
            "status": "ACTIVE",
            "schemaVersion": "V1",
            "payload": {
                "logId": Uuid::new_v4().to_string(),
                "producer": {
                    "event": {
                        "ansId": Uuid::new_v4().to_string(),
                        "ansName": format!("ans://{version}.{host}"),
                        "eventType": "AGENT_REGISTERED",
                        "agent": { "host": host, "name": "Test Agent", "version": version },
                        "attestations": {
                            "domainValidation": "ACME-DNS-01",
                            "identityCert": { "fingerprint": identity_fp, "type": "X509-OV-CLIENT" },
                            "serverCert": { "fingerprint": server_fp, "type": "X509-DV-SERVER" }
                        },
                        "expiresAt": (Timestamp::now() + std::time::Duration::from_secs(365 * 86_400)),
                        "issuedAt": Timestamp::now(),
                        "raId": "test-ra",
                        "timestamp": Timestamp::now()
                    },
                    "keyId": "test-key",
                    "signature": "test-sig"
                }
            }
        })).expect("test badge JSON should be valid")
    }

    fn create_test_cert_identity(cn: &str, fingerprint: &str) -> CertIdentity {
        CertIdentity {
            common_name: Some(cn.to_string()),
            dns_sans: vec![cn.to_string()],
            uri_sans: vec![],
            fingerprint: CertFingerprint::parse(fingerprint).unwrap(),
            raw_der: None,
            spki_der: None,
        }
    }

    #[tokio::test]
    async fn test_server_verification_success() {
        let host = "test.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        let badge = create_test_badge(host, "v1.0.0", fingerprint, "SHA256:aaa");
        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));

        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(host, fingerprint);
        let fqdn = Fqdn::new(host).unwrap();

        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(outcome.is_success());
    }

    #[tokio::test]
    async fn test_server_verification_not_ans_agent() {
        let dns_resolver = Arc::new(MockDnsResolver::new());
        let tlog_client = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(
            "unknown.example.com",
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
        );
        let fqdn = Fqdn::new("unknown.example.com").unwrap();

        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(outcome.is_not_ans_agent());
    }

    #[tokio::test]
    async fn test_server_verification_fingerprint_mismatch() {
        let host = "test.example.com";
        let badge_fingerprint =
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";
        let cert_fingerprint =
            "SHA256:0000000000000000000000000000000000000000000000000000000000000000";

        let badge = create_test_badge(host, "v1.0.0", badge_fingerprint, "SHA256:aaa");
        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));

        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(host, cert_fingerprint);
        let fqdn = Fqdn::new(host).unwrap();

        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(matches!(
            outcome,
            VerificationOutcome::FingerprintMismatch { .. }
        ));
    }

    #[tokio::test]
    async fn test_server_verification_invalid_status() {
        let host = "test.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        let mut badge = create_test_badge(host, "v1.0.0", fingerprint, "SHA256:aaa");
        badge.status = BadgeStatus::Revoked;

        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));

        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(host, fingerprint);
        let fqdn = Fqdn::new(host).unwrap();

        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(matches!(
            outcome,
            VerificationOutcome::InvalidStatus {
                status: BadgeStatus::Revoked,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn test_verification_outcome_is_success() {
        let badge = create_test_badge(
            "test.example.com",
            "v1.0.0",
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
            "SHA256:aaa",
        );

        let outcome = VerificationOutcome::Verified {
            badge,
            matched_fingerprint: CertFingerprint::parse(
                "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
            )
            .unwrap(),
        };

        assert!(outcome.is_success());
        assert!(!outcome.is_not_ans_agent());
    }

    #[tokio::test]
    async fn test_verification_with_cache() {
        let host = "test.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        let badge = create_test_badge(host, "v1.0.0", fingerprint, "SHA256:aaa");
        let cache = Arc::new(BadgeCache::with_defaults());
        let fqdn = Fqdn::new(host).unwrap();

        // Pre-populate cache
        cache
            .insert_for_fqdn_version(&fqdn, &Version::new(1, 0, 0), badge)
            .await;

        // Create verifier with empty DNS/TLog (should use cache)
        let dns_resolver = Arc::new(MockDnsResolver::new());
        let tlog_client = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: Some(cache),
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(host, fingerprint);

        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(outcome.is_success());
    }

    #[test]
    fn test_cert_identity_from_components() {
        let fingerprint = CertFingerprint::parse(
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
        )
        .unwrap();

        let identity = CertIdentity::new(
            Some("test.example.com".to_string()),
            vec!["test.example.com".to_string()],
            vec!["ans://v1.0.0.test.example.com".to_string()],
            fingerprint,
        );

        assert_eq!(identity.fqdn(), Some("test.example.com"));
        assert!(identity.ans_name().is_some());
        assert_eq!(identity.version(), Some(Version::new(1, 0, 0)));
    }

    #[test]
    fn test_cert_identity_from_fingerprint_and_cn() {
        let fingerprint = CertFingerprint::parse(
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
        )
        .unwrap();

        let identity =
            CertIdentity::from_fingerprint_and_cn(fingerprint, "test.example.com".to_string());

        assert_eq!(identity.fqdn(), Some("test.example.com"));
        assert!(identity.ans_name().is_none()); // No URI SANs
    }

    // =========================================================================
    // ClientVerifier Tests
    // =========================================================================

    fn create_mtls_cert_identity(host: &str, version: &str, fingerprint: &str) -> CertIdentity {
        CertIdentity {
            common_name: Some(host.to_string()),
            dns_sans: vec![host.to_string()],
            uri_sans: vec![format!("ans://{}.{}", version, host)],
            fingerprint: CertFingerprint::parse(fingerprint).unwrap(),
            raw_der: None,
            spki_der: None,
        }
    }

    #[tokio::test]
    async fn test_client_verification_success() {
        let host = "test.example.com";
        let version = "v1.0.0";
        let identity_fp = "SHA256:aebdc9da0c20d6d5e4999a773839095ed050a9d7252bf212056fddc0c38f3496";
        let server_fp = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        let badge = create_test_badge(host, version, server_fp, identity_fp);
        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ClientVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_mtls_cert_identity(host, version, identity_fp);
        let outcome = verifier.verify(&cert).await;

        assert!(outcome.is_success(), "Expected success, got: {:?}", outcome);
    }

    #[tokio::test]
    async fn test_client_verification_no_fqdn() {
        let dns_resolver = Arc::new(MockDnsResolver::new());
        let tlog_client = Arc::new(MockTransparencyLogClient::new());

        let verifier = ClientVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        // Create cert with no CN or DNS SANs
        let cert = CertIdentity {
            common_name: None,
            dns_sans: vec![],
            uri_sans: vec!["ans://v1.0.0.test.example.com".to_string()],
            fingerprint: CertFingerprint::parse(
                "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
            )
            .unwrap(),
            raw_der: None,
            spki_der: None,
        };

        let outcome = verifier.verify(&cert).await;
        assert!(matches!(outcome, VerificationOutcome::CertError(_)));
    }

    #[tokio::test]
    async fn test_client_verification_no_ans_name() {
        let dns_resolver = Arc::new(MockDnsResolver::new());
        let tlog_client = Arc::new(MockTransparencyLogClient::new());

        let verifier = ClientVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        // Create cert with CN but no URI SANs
        let cert = CertIdentity {
            common_name: Some("test.example.com".to_string()),
            dns_sans: vec!["test.example.com".to_string()],
            uri_sans: vec![],
            fingerprint: CertFingerprint::parse(
                "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
            )
            .unwrap(),
            raw_der: None,
            spki_der: None,
        };

        let outcome = verifier.verify(&cert).await;
        assert!(matches!(outcome, VerificationOutcome::CertError(_)));
    }

    #[tokio::test]
    async fn test_client_verification_fingerprint_mismatch() {
        let host = "test.example.com";
        let version = "v1.0.0";
        let badge_identity_fp =
            "SHA256:aebdc9da0c20d6d5e4999a773839095ed050a9d7252bf212056fddc0c38f3496";
        let cert_identity_fp =
            "SHA256:0000000000000000000000000000000000000000000000000000000000000000";

        let badge = create_test_badge(host, version, "SHA256:server", badge_identity_fp);
        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ClientVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_mtls_cert_identity(host, version, cert_identity_fp);
        let outcome = verifier.verify(&cert).await;

        assert!(matches!(
            outcome,
            VerificationOutcome::FingerprintMismatch { .. }
        ));
    }

    #[tokio::test]
    async fn test_client_verification_ans_name_mismatch() {
        let host = "test.example.com";
        let badge_version = "v1.0.0";
        let cert_version = "v2.0.0";
        let identity_fp = "SHA256:aebdc9da0c20d6d5e4999a773839095ed050a9d7252bf212056fddc0c38f3496";

        // Badge has v1.0.0, cert has v2.0.0
        let badge = create_test_badge(host, badge_version, "SHA256:server", identity_fp);
        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(2, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ClientVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_mtls_cert_identity(host, cert_version, identity_fp);
        let outcome = verifier.verify(&cert).await;

        assert!(matches!(
            outcome,
            VerificationOutcome::AnsNameMismatch { .. }
        ));
    }

    // =========================================================================
    // VerificationOutcome Tests
    // =========================================================================

    #[test]
    fn test_verification_outcome_badge() {
        let badge = create_test_badge(
            "test.example.com",
            "v1.0.0",
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
            "SHA256:aaa",
        );

        // Verified has badge
        let outcome = VerificationOutcome::Verified {
            badge: badge.clone(),
            matched_fingerprint: CertFingerprint::parse(
                "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
            )
            .unwrap(),
        };
        assert!(outcome.badge().is_some());

        // InvalidStatus has badge
        let outcome = VerificationOutcome::InvalidStatus {
            status: BadgeStatus::Revoked,
            badge: badge.clone(),
        };
        assert!(outcome.badge().is_some());

        // FingerprintMismatch has badge
        let outcome = VerificationOutcome::FingerprintMismatch {
            expected: "SHA256:a".to_string(),
            actual: "SHA256:b".to_string(),
            badge: badge.clone(),
        };
        assert!(outcome.badge().is_some());

        // HostnameMismatch has badge
        let outcome = VerificationOutcome::HostnameMismatch {
            expected: "a.com".to_string(),
            actual: "b.com".to_string(),
            badge: badge.clone(),
        };
        assert!(outcome.badge().is_some());

        // AnsNameMismatch has badge
        let outcome = VerificationOutcome::AnsNameMismatch {
            expected: "ans://v1.0.0.a.com".to_string(),
            actual: "ans://v2.0.0.a.com".to_string(),
            badge,
        };
        assert!(outcome.badge().is_some());

        // NotAnsAgent has no badge
        let outcome = VerificationOutcome::NotAnsAgent {
            fqdn: "test.com".to_string(),
        };
        assert!(outcome.badge().is_none());

        // DnsError has no badge
        let outcome = VerificationOutcome::DnsError(DnsError::NotFound {
            fqdn: "test.com".to_string(),
        });
        assert!(outcome.badge().is_none());
    }

    #[test]
    fn test_verification_outcome_into_result() {
        let badge = create_test_badge(
            "test.example.com",
            "v1.0.0",
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
            "SHA256:aaa",
        );

        // Verified -> Ok
        let outcome = VerificationOutcome::Verified {
            badge: badge.clone(),
            matched_fingerprint: CertFingerprint::parse(
                "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
            )
            .unwrap(),
        };
        assert!(outcome.into_result().is_ok());

        // NotAnsAgent -> Err
        let outcome = VerificationOutcome::NotAnsAgent {
            fqdn: "test.com".to_string(),
        };
        assert!(outcome.into_result().is_err());

        // InvalidStatus -> Err
        let outcome = VerificationOutcome::InvalidStatus {
            status: BadgeStatus::Revoked,
            badge: badge.clone(),
        };
        assert!(outcome.into_result().is_err());

        // FingerprintMismatch -> Err
        let outcome = VerificationOutcome::FingerprintMismatch {
            expected: "a".to_string(),
            actual: "b".to_string(),
            badge: badge.clone(),
        };
        assert!(outcome.into_result().is_err());

        // HostnameMismatch -> Err
        let outcome = VerificationOutcome::HostnameMismatch {
            expected: "a.com".to_string(),
            actual: "b.com".to_string(),
            badge: badge.clone(),
        };
        assert!(outcome.into_result().is_err());

        // AnsNameMismatch -> Err
        let outcome = VerificationOutcome::AnsNameMismatch {
            expected: "a".to_string(),
            actual: "b".to_string(),
            badge,
        };
        assert!(outcome.into_result().is_err());

        // DnsError -> Err
        let outcome = VerificationOutcome::DnsError(DnsError::NotFound {
            fqdn: "test.com".to_string(),
        });
        assert!(outcome.into_result().is_err());

        // TlogError -> Err
        let outcome = VerificationOutcome::TlogError(TlogError::ServiceUnavailable);
        assert!(outcome.into_result().is_err());

        // DaneError -> Err
        let outcome = VerificationOutcome::DaneError(DaneError::FingerprintMismatch);
        assert!(outcome.into_result().is_err());
    }

    // =========================================================================
    // Hostname Mismatch Tests
    // =========================================================================

    #[tokio::test]
    async fn test_server_verification_hostname_mismatch() {
        let badge_host = "badge.example.com";
        let cert_host = "different.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        let badge = create_test_badge(badge_host, "v1.0.0", fingerprint, "SHA256:aaa");
        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        // DNS lookup uses cert_host but badge contains badge_host
        let dns_resolver =
            Arc::new(MockDnsResolver::new().with_records(cert_host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(cert_host, fingerprint);
        let fqdn = Fqdn::new(cert_host).unwrap();

        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(
            matches!(outcome, VerificationOutcome::HostnameMismatch { .. }),
            "Expected HostnameMismatch, got: {:?}",
            outcome
        );
    }

    // =========================================================================
    // Prefetch Tests
    // =========================================================================

    #[tokio::test]
    async fn test_server_verifier_prefetch_success() {
        let host = "test.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        let badge = create_test_badge(host, "v1.0.0", fingerprint, "SHA256:aaa");
        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client =
            Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge.clone()));

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: Some(Arc::new(BadgeCache::with_defaults())),
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let fqdn = Fqdn::new(host).unwrap();
        let result = verifier.prefetch(&fqdn).await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap().agent_host(), host);
    }

    #[tokio::test]
    async fn test_server_verifier_prefetch_not_found() {
        let dns_resolver = Arc::new(MockDnsResolver::new());
        let tlog_client = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let fqdn = Fqdn::new("unknown.example.com").unwrap();
        let result = verifier.prefetch(&fqdn).await;

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), AnsError::Dns(_)));
    }

    // =========================================================================
    // FailurePolicy Tests
    // =========================================================================

    #[tokio::test]
    async fn test_failure_policy_fail_open_with_cache_no_cache() {
        let dns_resolver = Arc::new(MockDnsResolver::new().with_error(
            "test.example.com",
            DnsError::LookupFailed {
                fqdn: "test.example.com".to_string(),
                reason: "timeout".to_string(),
            },
        ));
        let tlog_client = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: Some(Arc::new(BadgeCache::with_defaults())),
            failure_policy: FailurePolicy::FailOpenWithCache {
                max_staleness: Duration::from_secs(600),
            },
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(
            "test.example.com",
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
        );
        let fqdn = Fqdn::new("test.example.com").unwrap();

        let outcome = verifier.verify(&fqdn, &cert).await;
        // No cached badge, so returns DNS error
        assert!(matches!(outcome, VerificationOutcome::DnsError(_)));
    }

    #[tokio::test]
    async fn test_failure_policy_fail_open_with_cache_uses_cache() {
        let host = "test.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        let badge = create_test_badge(host, "v1.0.0", fingerprint, "SHA256:aaa");
        let cache = Arc::new(BadgeCache::with_defaults());
        let fqdn = Fqdn::new(host).unwrap();

        // Pre-populate cache
        cache
            .insert_for_fqdn_version(&fqdn, &Version::new(1, 0, 0), badge)
            .await;

        let dns_resolver = Arc::new(MockDnsResolver::new().with_error(
            host,
            DnsError::LookupFailed {
                fqdn: host.to_string(),
                reason: "timeout".to_string(),
            },
        ));
        let tlog_client = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: Some(cache),
            failure_policy: FailurePolicy::FailOpenWithCache {
                max_staleness: Duration::from_secs(600),
            },
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(host, fingerprint);

        let outcome = verifier.verify(&fqdn, &cert).await;
        // Should use cached badge and verify successfully
        assert!(
            outcome.is_success(),
            "Expected success with cache, got: {:?}",
            outcome
        );
    }

    #[test]
    fn test_cert_identity_from_der_server_cert() {
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, SanType};

        // Generate a server certificate on the fly
        let key_pair = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "test.agent.local");
        params.subject_alt_names.push(SanType::DnsName(
            "test.agent.local".to_string().try_into().unwrap(),
        ));
        params.subject_alt_names.push(SanType::URI(
            "ans://v1.0.0.test.agent.local".try_into().unwrap(),
        ));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let cert = params.self_signed(&key_pair).unwrap();
        let der = cert.der();

        let identity = CertIdentity::from_der(der).expect("should parse DER certificate");

        // Verify CN
        assert_eq!(
            identity.common_name.as_deref(),
            Some("test.agent.local"),
            "CN should be test.agent.local"
        );

        // Verify DNS SAN
        assert!(
            identity.dns_sans.contains(&"test.agent.local".to_string()),
            "DNS SANs should contain test.agent.local, got: {:?}",
            identity.dns_sans
        );

        // Verify URI SAN (ANS name)
        assert!(
            identity
                .uri_sans
                .contains(&"ans://v1.0.0.test.agent.local".to_string()),
            "URI SANs should contain ans://v1.0.0.test.agent.local, got: {:?}",
            identity.uri_sans
        );

        // Verify fingerprint matches what we compute from the same DER bytes
        let expected_fp = CertFingerprint::from_der(der);
        assert_eq!(
            identity.fingerprint, expected_fp,
            "Fingerprint should match computed fingerprint from same DER"
        );

        // Verify convenience methods
        assert_eq!(identity.fqdn(), Some("test.agent.local"));
        let ans_name = identity.ans_name().expect("should have ANS name");
        assert_eq!(ans_name.fqdn().as_str(), "test.agent.local");
        assert_eq!(identity.version(), Some(Version::new(1, 0, 0)));
    }

    #[test]
    fn test_cert_identity_from_der_client_cert() {
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, SanType};

        // Generate a client (identity) certificate on the fly
        let key_pair = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "test.agent.local");
        params.subject_alt_names.push(SanType::DnsName(
            "test.agent.local".to_string().try_into().unwrap(),
        ));
        params.subject_alt_names.push(SanType::URI(
            "ans://v1.0.0.test.agent.local".try_into().unwrap(),
        ));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

        let cert = params.self_signed(&key_pair).unwrap();
        let der = cert.der();

        let identity = CertIdentity::from_der(der).expect("should parse DER certificate");

        assert_eq!(identity.common_name.as_deref(), Some("test.agent.local"));
        assert!(identity.dns_sans.contains(&"test.agent.local".to_string()));
        assert!(
            identity
                .uri_sans
                .contains(&"ans://v1.0.0.test.agent.local".to_string())
        );

        let expected_fp = CertFingerprint::from_der(der);
        assert_eq!(identity.fingerprint, expected_fp);
    }

    #[test]
    fn test_cert_identity_from_der_invalid_bytes() {
        let result = CertIdentity::from_der(b"not a certificate");
        assert!(result.is_err(), "Should fail on invalid DER bytes");
    }

    #[tokio::test]
    async fn test_server_verifier_builder_dane_policy() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        // with_dane_if_present convenience method
        let verifier = ServerVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns.clone())
            .tlog_client(tlog.clone())
            .with_dane_if_present()
            .build()
            .await
            .unwrap();
        assert_eq!(verifier.dane_policy, DanePolicy::ValidateIfPresent);

        // require_dane convenience method
        let verifier = ServerVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns.clone())
            .tlog_client(tlog.clone())
            .require_dane()
            .build()
            .await
            .unwrap();
        assert_eq!(verifier.dane_policy, DanePolicy::Required);

        // explicit dane_policy
        let verifier = ServerVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns.clone())
            .tlog_client(tlog.clone())
            .dane_policy(DanePolicy::Disabled)
            .build()
            .await
            .unwrap();
        assert_eq!(verifier.dane_policy, DanePolicy::Disabled);
    }

    #[tokio::test]
    async fn test_server_verifier_builder_dane_port() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        // Default port is 443
        let verifier = ServerVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns.clone())
            .tlog_client(tlog.clone())
            .build()
            .await
            .unwrap();
        assert_eq!(verifier.dane_port, 443);

        // Custom port
        let verifier = ServerVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns.clone())
            .tlog_client(tlog.clone())
            .dane_port(8443)
            .build()
            .await
            .unwrap();
        assert_eq!(verifier.dane_port, 8443);
    }

    #[tokio::test]
    async fn test_server_verifier_builder_failure_policy() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns)
            .tlog_client(tlog)
            .failure_policy(FailurePolicy::FailClosed)
            .build()
            .await
            .unwrap();
        assert!(matches!(verifier.failure_policy, FailurePolicy::FailClosed));
    }

    // =========================================================================
    // Refresh-on-Mismatch Tests
    // =========================================================================

    #[tokio::test]
    async fn test_server_verification_refresh_on_mismatch_succeeds() {
        let host = "test.example.com";
        let old_fp = "SHA256:0000000000000000000000000000000000000000000000000000000000000000";
        let new_fp = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        // First badge has old fingerprint (will mismatch)
        // After refresh, tlog returns badge with new fingerprint
        let badge_url = "https://tlog.example.com/v1/agents/test-id";
        let updated_badge = create_test_badge(host, "v1.0.0", new_fp, "SHA256:aaa");

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        // Mock always returns updated badge (simulates tlog updated after cert renewal)
        let tlog_client =
            Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, updated_badge));

        let cache = Arc::new(BadgeCache::with_defaults());
        let fqdn = Fqdn::new(host).unwrap();

        // Pre-populate cache with stale badge (old fingerprint)
        let stale_badge = create_test_badge(host, "v1.0.0", old_fp, "SHA256:aaa");
        cache
            .insert_for_fqdn_version(&fqdn, &Version::new(1, 0, 0), stale_badge)
            .await;

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: Some(cache),
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        // Cert has the NEW fingerprint — cache has OLD → mismatch → refresh → success
        let cert = create_test_cert_identity(host, new_fp);
        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(
            outcome.is_success(),
            "Expected success after refresh, got: {:?}",
            outcome
        );
    }

    #[tokio::test]
    async fn test_server_verification_refresh_on_mismatch_still_fails() {
        let host = "test.example.com";
        let badge_fp = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";
        let cert_fp = "SHA256:0000000000000000000000000000000000000000000000000000000000000000";

        let badge_url = "https://tlog.example.com/v1/agents/test-id";
        // Badge always has badge_fp, cert always has cert_fp — never matches
        let badge = create_test_badge(host, "v1.0.0", badge_fp, "SHA256:aaa");

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(host, cert_fp);
        let fqdn = Fqdn::new(host).unwrap();

        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(
            matches!(outcome, VerificationOutcome::FingerprintMismatch { .. }),
            "Expected FingerprintMismatch after refresh still fails, got: {:?}",
            outcome
        );
    }

    #[tokio::test]
    async fn test_client_verification_refresh_on_mismatch_succeeds() {
        let host = "test.example.com";
        let version = "v1.0.0";
        let old_identity_fp =
            "SHA256:0000000000000000000000000000000000000000000000000000000000000000";
        let new_identity_fp =
            "SHA256:aebdc9da0c20d6d5e4999a773839095ed050a9d7252bf212056fddc0c38f3496";
        let server_fp = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        let badge_url = "https://tlog.example.com/v1/agents/test-id";
        // Tlog returns updated badge with new identity fingerprint
        let updated_badge = create_test_badge(host, version, server_fp, new_identity_fp);

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client =
            Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, updated_badge));

        let cache = Arc::new(BadgeCache::with_defaults());
        let fqdn = Fqdn::new(host).unwrap();
        let ver = Version::new(1, 0, 0);

        // Pre-populate cache with stale badge (old identity fingerprint)
        let stale_badge = create_test_badge(host, version, server_fp, old_identity_fp);
        cache
            .insert_for_fqdn_version(&fqdn, &ver, stale_badge)
            .await;

        let verifier = ClientVerifier {
            dns_resolver,
            tlog_client,
            cache: Some(cache),
            failure_policy: FailurePolicy::FailClosed,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        // Client cert has new fingerprint — cache has old → mismatch → refresh → success
        let cert = create_mtls_cert_identity(host, version, new_identity_fp);
        let outcome = verifier.verify(&cert).await;
        assert!(
            outcome.is_success(),
            "Expected success after client refresh, got: {:?}",
            outcome
        );
    }

    // =========================================================================
    // Trusted RA Domain Validation Tests
    // =========================================================================

    #[test]
    fn test_validate_badge_domain_unit_rejects_when_none() {
        assert!(validate_badge_domain(None, "https://tlog.example.com/v1/agents/test").is_err());
    }

    #[test]
    fn test_validate_badge_domain_unit_allows_trusted() {
        let trusted: HashSet<String> = ["tlog.example.com".to_string()].into();
        assert!(
            validate_badge_domain(Some(&trusted), "https://tlog.example.com/v1/agents/test")
                .is_ok()
        );
    }

    #[test]
    fn test_validate_badge_domain_unit_rejects_untrusted() {
        let trusted: HashSet<String> = ["tlog.example.com".to_string()].into();
        let err = validate_badge_domain(Some(&trusted), "https://evil.attacker.com/v1/agents/test")
            .unwrap_err();
        assert!(
            matches!(err, TlogError::UntrustedDomain { domain, .. } if domain == "evil.attacker.com")
        );
    }

    #[test]
    fn test_validate_badge_domain_unit_multiple_trusted() {
        let trusted: HashSet<String> = [
            "tlog1.example.com".to_string(),
            "tlog2.example.com".to_string(),
        ]
        .into();
        assert!(validate_badge_domain(Some(&trusted), "https://tlog1.example.com/badge").is_ok());
        assert!(validate_badge_domain(Some(&trusted), "https://tlog2.example.com/badge").is_ok());
        assert!(validate_badge_domain(Some(&trusted), "https://tlog3.example.com/badge").is_err());
    }

    #[tokio::test]
    async fn test_trusted_ra_none_rejects_unconfigured_trust() {
        let host = "test.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";
        let badge = create_test_badge(host, "v1.0.0", fingerprint, "SHA256:aaa");
        let badge_url = "https://any-domain.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };
        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let mut verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };
        // Exercise the fetch-time guard even if internal construction bypasses
        // the public builder's configuration validation.
        verifier.trusted_ra_domains = None;

        let cert = create_test_cert_identity(host, fingerprint);
        let fqdn = Fqdn::new(host).unwrap();
        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(matches!(
            outcome,
            VerificationOutcome::TlogError(TlogError::UntrustedDomain { .. })
        ));
    }

    #[tokio::test]
    async fn test_trusted_ra_allows_trusted_domain() {
        let host = "test.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";
        let badge = create_test_badge(host, "v1.0.0", fingerprint, "SHA256:aaa");
        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };
        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(["tlog.example.com".to_string()].into()),
        };

        let cert = create_test_cert_identity(host, fingerprint);
        let fqdn = Fqdn::new(host).unwrap();
        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(outcome.is_success(), "Trusted domain should succeed");
    }

    #[tokio::test]
    async fn test_trusted_ra_rejects_untrusted_domain() {
        let host = "test.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";
        let badge = create_test_badge(host, "v1.0.0", fingerprint, "SHA256:aaa");
        let badge_url = "https://evil.attacker.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };
        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Disabled,
            dane_port: 443,
            trusted_ra_domains: Some(["tlog.example.com".to_string()].into()),
        };

        let cert = create_test_cert_identity(host, fingerprint);
        let fqdn = Fqdn::new(host).unwrap();
        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(
            matches!(
                outcome,
                VerificationOutcome::TlogError(TlogError::UntrustedDomain { .. })
            ),
            "Untrusted domain should be rejected, got: {:?}",
            outcome
        );
    }

    #[tokio::test]
    async fn test_trusted_ra_client_rejects_untrusted() {
        let host = "test.example.com";
        let version = "v1.0.0";
        let identity_fp = "SHA256:aebdc9da0c20d6d5e4999a773839095ed050a9d7252bf212056fddc0c38f3496";
        let server_fp = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";
        let badge = create_test_badge(host, version, server_fp, identity_fp);
        let badge_url = "https://evil.attacker.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };
        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ClientVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            trusted_ra_domains: Some(["tlog.example.com".to_string()].into()),
        };

        let cert = create_mtls_cert_identity(host, version, identity_fp);
        let outcome = verifier.verify(&cert).await;
        assert!(
            matches!(
                outcome,
                VerificationOutcome::TlogError(TlogError::UntrustedDomain { .. })
            ),
            "Client verifier should reject untrusted domain, got: {:?}",
            outcome
        );
    }

    #[tokio::test]
    async fn test_trusted_ra_builder_propagation() {
        let dns_resolver = Arc::new(MockDnsResolver::new());
        let tlog_client = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier::builder()
            .dns_resolver(dns_resolver as Arc<dyn DnsResolver>)
            .tlog_client(tlog_client as Arc<dyn TransparencyLogClient>)
            .trusted_ra_domains(["tlog.example.com", "tlog2.example.com"])
            .build()
            .await
            .unwrap();

        // Verify the builder propagated the trusted domains correctly
        let trusted = verifier.trusted_ra_domains.as_ref().unwrap();
        assert!(trusted.contains("tlog.example.com"));
        assert!(trusted.contains("tlog2.example.com"));
        assert_eq!(trusted.len(), 2);
    }

    // =========================================================================
    // 7a: VerificationOutcome::into_result() — CertError and ParseError branches
    // =========================================================================

    #[test]
    fn test_outcome_into_result_cert_error() {
        let outcome =
            VerificationOutcome::CertError(CryptoError::ParseFailed("bad cert".to_string()));
        let err = outcome.into_result().unwrap_err();
        assert!(matches!(err, AnsError::Certificate(_)));
    }

    #[test]
    fn test_outcome_into_result_parse_error() {
        let outcome = VerificationOutcome::ParseError(ans_types::ParseError::InvalidFqdn(
            "bad fqdn".to_string(),
        ));
        let err = outcome.into_result().unwrap_err();
        assert!(matches!(err, AnsError::Parse(_)));
    }

    #[test]
    fn test_outcome_into_result_dane_error() {
        let outcome = VerificationOutcome::DaneError(DaneError::FingerprintMismatch);
        let err = outcome.into_result().unwrap_err();
        assert!(matches!(
            err,
            AnsError::Verification(VerificationError::DaneVerificationFailed(_))
        ));
    }

    #[test]
    fn test_outcome_into_result_dns_error() {
        let outcome = VerificationOutcome::DnsError(DnsError::Timeout {
            fqdn: "test.example.com".to_string(),
        });
        let err = outcome.into_result().unwrap_err();
        assert!(matches!(err, AnsError::Dns(DnsError::Timeout { .. })));
    }

    #[test]
    fn test_outcome_into_result_tlog_error() {
        let outcome = VerificationOutcome::TlogError(TlogError::ServiceUnavailable);
        let err = outcome.into_result().unwrap_err();
        assert!(matches!(
            err,
            AnsError::TransparencyLog(TlogError::ServiceUnavailable)
        ));
    }

    // =========================================================================
    // 7b: AnsVerifierBuilder DNS presets
    // =========================================================================

    #[tokio::test]
    async fn test_builder_dns_cloudflare() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        // Test that the builder method configures correctly
        let verifier = AnsVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .dns_cloudflare() // preset is ignored when custom resolver is set
            .build()
            .await
            .unwrap();

        // Verify the builder produces a working verifier
        let dbg = format!("{verifier:?}");
        assert!(dbg.contains("AnsVerifier"));
    }

    #[tokio::test]
    async fn test_builder_dns_nameservers() {
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = AnsVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_nameservers(&[std::net::Ipv4Addr::new(1, 1, 1, 1)])
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .build()
            .await
            .unwrap();

        let dbg = format!("{verifier:?}");
        assert!(dbg.contains("AnsVerifier"));
    }

    #[tokio::test]
    async fn test_builder_dns_preset_path() {
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = AnsVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_preset(DnsResolverConfig::Cloudflare)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .build()
            .await
            .unwrap();

        let dbg = format!("{verifier:?}");
        assert!(dbg.contains("AnsVerifier"));
    }

    // =========================================================================
    // 7c: AnsVerifier rustls methods
    // =========================================================================

    #[cfg(feature = "rustls")]
    #[tokio::test]
    async fn test_client_cert_verifier_without_pem() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = AnsVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .build()
            .await
            .unwrap();

        let result = verifier.client_cert_verifier();
        assert!(result.is_err());
    }

    #[cfg(feature = "rustls")]
    #[tokio::test]
    async fn test_client_cert_verifier_with_pem() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca = rcgen::generate_simple_self_signed(vec!["ANS Test CA".to_string()]).unwrap();
        let ca_pem = ca.cert.pem();

        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = AnsVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .private_ca_pem(ca_pem.as_bytes().to_vec())
            .build()
            .await
            .unwrap();

        let cv = verifier.client_cert_verifier().unwrap();
        assert!(cv.requires_client_cert());
    }

    #[cfg(feature = "rustls")]
    #[tokio::test]
    async fn test_client_cert_verifier_optional_with_pem() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca = rcgen::generate_simple_self_signed(vec!["ANS Test CA".to_string()]).unwrap();
        let ca_pem = ca.cert.pem();

        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = AnsVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .private_ca_pem(ca_pem.as_bytes().to_vec())
            .build()
            .await
            .unwrap();

        let cv = verifier.client_cert_verifier_optional().unwrap();
        assert!(!cv.requires_client_cert());
    }

    #[cfg(feature = "rustls")]
    #[tokio::test]
    async fn test_server_cert_verifier() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = AnsVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .build()
            .await
            .unwrap();

        let fp = CertFingerprint::parse(
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
        )
        .unwrap();
        let sv = verifier.server_cert_verifier(&fp).unwrap();
        assert_eq!(sv.expected_fingerprint(), &fp);
    }

    // =========================================================================
    // 7d: Builder configuration methods
    // =========================================================================

    #[tokio::test]
    async fn test_builder_with_caching() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = AnsVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .with_caching()
            .build()
            .await
            .unwrap();

        // Verify the verifier was built with caching
        assert!(format!("{verifier:?}").contains("has_cache"));
    }

    #[tokio::test]
    async fn test_builder_with_cache_config() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = AnsVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .with_cache_config(CacheConfig::default())
            .build()
            .await
            .unwrap();

        assert!(format!("{verifier:?}").contains("AnsVerifier"));
    }

    #[tokio::test]
    async fn test_builder_with_dane_if_present() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .with_dane_if_present()
            .build()
            .await
            .unwrap();

        assert_eq!(verifier.dane_policy, DanePolicy::ValidateIfPresent);
    }

    #[tokio::test]
    async fn test_builder_require_dane() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .require_dane()
            .build()
            .await
            .unwrap();

        assert_eq!(verifier.dane_policy, DanePolicy::Required);
    }

    #[tokio::test]
    async fn test_builder_dane_port() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier::builder()
            .trusted_ra_domains(["tlog.example.com"])
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .dane_port(8443)
            .build()
            .await
            .unwrap();

        assert_eq!(verifier.dane_port, 8443);
    }

    #[tokio::test]
    async fn test_builder_trusted_ra_domains() {
        let dns = Arc::new(MockDnsResolver::new());
        let tlog = Arc::new(MockTransparencyLogClient::new());

        let verifier = ServerVerifier::builder()
            .dns_resolver(dns as Arc<dyn DnsResolver>)
            .tlog_client(tlog as Arc<dyn TransparencyLogClient>)
            .trusted_ra_domains(["tlog.example.com"])
            .build()
            .await
            .unwrap();

        assert!(verifier.trusted_ra_domains.is_some());
        assert!(
            verifier
                .trusted_ra_domains
                .unwrap()
                .contains("tlog.example.com")
        );
    }

    // =========================================================================
    // 7e: DANE Required failure path
    // =========================================================================

    #[tokio::test]
    async fn test_dane_required_no_tlsa_records() {
        let host = "test.example.com";
        let fingerprint = "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904";

        let badge = create_test_badge(host, "v1.0.0", fingerprint, "SHA256:aaa");
        let badge_url = "https://tlog.example.com/v1/agents/test-id";

        let dns_record = BadgeRecord {
            format_version: "ans-badge1".to_string(),
            version: Some(Version::new(1, 0, 0)),
            url: badge_url.to_string(),
        };

        // No TLSA records configured — DANE Required should fail
        let dns_resolver = Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
        let tlog_client = Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

        let verifier = ServerVerifier {
            dns_resolver,
            tlog_client,
            cache: None,
            failure_policy: FailurePolicy::FailClosed,
            dane_policy: DanePolicy::Required,
            dane_port: 443,
            trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
        };

        let cert = create_test_cert_identity(host, fingerprint);
        let fqdn = Fqdn::new(host).unwrap();

        let outcome = verifier.verify(&fqdn, &cert).await;
        assert!(
            matches!(outcome, VerificationOutcome::DaneError(_)),
            "Expected DaneError for required DANE with no TLSA records, got: {outcome:?}"
        );
    }

    // =========================================================================
    // VerificationOutcome helpers
    // =========================================================================

    #[test]
    fn test_outcome_badge_returns_none_for_errors() {
        let outcome = VerificationOutcome::DnsError(DnsError::Timeout {
            fqdn: "test.example.com".to_string(),
        });
        assert!(outcome.badge().is_none());

        let outcome = VerificationOutcome::NotAnsAgent {
            fqdn: "test.example.com".to_string(),
        };
        assert!(outcome.badge().is_none());
    }

    #[test]
    fn test_outcome_badge_returns_some_for_mismatches() {
        let badge = create_test_badge(
            "test.example.com",
            "v1.0.0",
            "SHA256:e7b64d16f42055d6faf382a43dc35b98be76aba0db145a904b590a034b33b904",
            "SHA256:aaa",
        );

        let outcome = VerificationOutcome::HostnameMismatch {
            expected: "test.example.com".to_string(),
            actual: "other.example.com".to_string(),
            badge,
        };
        assert!(outcome.badge().is_some());
    }

    #[test]
    fn test_server_verifier_debug_format() {
        let dbg = format!("{:?}", ServerVerifierBuilder::default());
        assert!(dbg.contains("ServerVerifierBuilder"));
    }

    // ── SCITT integration tests ─────────────────────────────────────────────

    #[cfg(feature = "scitt")]
    mod scitt_integration {
        use super::*;
        use crate::scitt::{
            RefreshableKeyStore, ScittError, ScittHeaders, ScittKeyStore,
            compute_sig_structure_digest, verify_status_token,
        };
        use base64::prelude::{BASE64_STANDARD, Engine as _};
        use p256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner as _};
        use p256::pkcs8::EncodePublicKey as _;
        use sha2::{Digest, Sha256};

        // ── Test helpers ────────────────────────────────────────────────

        fn make_key_and_store(seed: u8) -> (SigningKey, ScittKeyStore) {
            let signing_key = SigningKey::from_slice(&[seed; 32]).unwrap();
            let verifying_key = signing_key.verifying_key();
            let spki_doc = verifying_key.to_public_key_der().unwrap();
            let spki_der = spki_doc.as_bytes();
            let digest = Sha256::digest(spki_der);
            let kid: [u8; 4] = [digest[0], digest[1], digest[2], digest[3]];
            let key_hash_hex = hex::encode(kid);
            let spki_b64 = BASE64_STANDARD.encode(spki_der);
            let key_string = format!("tl.example.com+{key_hash_hex}+{spki_b64}");
            let store = ScittKeyStore::from_c2sp_keys(&[key_string]).unwrap();
            (signing_key, store)
        }

        fn build_protected_bytes(signing_key: &SigningKey) -> Vec<u8> {
            let spki_doc = signing_key.verifying_key().to_public_key_der().unwrap();
            let spki_der = spki_doc.as_bytes();
            let digest = Sha256::digest(spki_der);
            let kid = vec![digest[0], digest[1], digest[2], digest[3]];
            let pairs = vec![
                (
                    ciborium::Value::Integer(1.into()),
                    ciborium::Value::Integer((-7_i64).into()),
                ),
                (
                    ciborium::Value::Integer(4.into()),
                    ciborium::Value::Bytes(kid),
                ),
            ];
            let map = ciborium::Value::Map(pairs);
            let mut buf = Vec::new();
            ciborium::ser::into_writer(&map, &mut buf).unwrap();
            buf
        }

        fn build_cbor_payload(
            agent_id: &str,
            status: &str,
            iat: i64,
            exp: i64,
            ans_name: &str,
            identity_certs: &[(String, String)],
            server_certs: &[(String, String)],
        ) -> Vec<u8> {
            let mut pairs: Vec<(ciborium::Value, ciborium::Value)> = Vec::new();
            pairs.push((
                ciborium::Value::Integer(1.into()),
                ciborium::Value::Text(agent_id.to_string()),
            ));
            pairs.push((
                ciborium::Value::Integer(2.into()),
                ciborium::Value::Text(status.to_string()),
            ));
            pairs.push((
                ciborium::Value::Integer(3.into()),
                ciborium::Value::Integer(iat.into()),
            ));
            pairs.push((
                ciborium::Value::Integer(4.into()),
                ciborium::Value::Integer(exp.into()),
            ));
            pairs.push((
                ciborium::Value::Integer(5.into()),
                ciborium::Value::Text(ans_name.to_string()),
            ));
            let id_certs: Vec<ciborium::Value> = identity_certs
                .iter()
                .map(|(fp, ct)| {
                    ciborium::Value::Map(vec![
                        (
                            ciborium::Value::Text("fingerprint".to_string()),
                            ciborium::Value::Text(fp.clone()),
                        ),
                        (
                            ciborium::Value::Text("cert_type".to_string()),
                            ciborium::Value::Text(ct.clone()),
                        ),
                    ])
                })
                .collect();
            pairs.push((
                ciborium::Value::Integer(6.into()),
                ciborium::Value::Array(id_certs),
            ));
            let srv_certs: Vec<ciborium::Value> = server_certs
                .iter()
                .map(|(fp, ct)| {
                    ciborium::Value::Map(vec![
                        (
                            ciborium::Value::Text("fingerprint".to_string()),
                            ciborium::Value::Text(fp.clone()),
                        ),
                        (
                            ciborium::Value::Text("cert_type".to_string()),
                            ciborium::Value::Text(ct.clone()),
                        ),
                    ])
                })
                .collect();
            pairs.push((
                ciborium::Value::Integer(7.into()),
                ciborium::Value::Array(srv_certs),
            ));
            pairs.push((
                ciborium::Value::Integer(8.into()),
                ciborium::Value::Map(vec![]),
            ));
            let map = ciborium::Value::Map(pairs);
            let mut buf = Vec::new();
            ciborium::ser::into_writer(&map, &mut buf).unwrap();
            buf
        }

        fn make_token(signing_key: &SigningKey, payload: &[u8]) -> Vec<u8> {
            let protected_bytes = build_protected_bytes(signing_key);
            let digest = compute_sig_structure_digest(&protected_bytes, payload).unwrap();
            let (sig, _): (p256::ecdsa::Signature, _) = signing_key.sign_prehash(&digest).unwrap();
            let sig_bytes = sig.to_bytes().to_vec();
            let array = ciborium::Value::Array(vec![
                ciborium::Value::Bytes(protected_bytes),
                ciborium::Value::Map(vec![]),
                ciborium::Value::Bytes(payload.to_vec()),
                ciborium::Value::Bytes(sig_bytes),
            ]);
            let mut buf = Vec::new();
            ciborium::ser::into_writer(&array, &mut buf).unwrap();
            buf
        }

        fn future_exp() -> i64 {
            4_102_444_800 // 2100-01-01 00:00:00 UTC
        }

        fn past_exp() -> i64 {
            946_684_800 // 2000-01-01 00:00:00 UTC
        }

        fn nil_uuid() -> String {
            "00000000-0000-0000-0000-000000000000".to_string()
        }

        fn test_fp() -> String {
            format!("SHA256:{}", "00".repeat(32))
        }

        fn test_fp2() -> String {
            format!("SHA256:{}", "11".repeat(32))
        }

        fn make_verifier_with_scitt(
            host: &str,
            badge_fingerprint: &str,
            key_store: Arc<ScittKeyStore>,
            tier_policy: ScittTierPolicy,
        ) -> AnsVerifier {
            let identity_fp = test_fp2();
            let mut badge = create_test_badge(host, "v1.0.0", badge_fingerprint, &identity_fp);
            badge.payload.producer.event.ans_id = Uuid::nil();
            let badge_url = "https://tlog.example.com/v1/agents/test-id";
            let dns_record = BadgeRecord {
                format_version: "ans-badge1".to_string(),
                version: Some(Version::new(1, 0, 0)),
                url: badge_url.to_string(),
            };
            let dns_resolver =
                Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
            let tlog_client =
                Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

            let server_verifier = ServerVerifier {
                dns_resolver: dns_resolver.clone(),
                tlog_client: tlog_client.clone(),
                cache: None,
                failure_policy: FailurePolicy::FailClosed,
                dane_policy: DanePolicy::Disabled,
                dane_port: 443,
                trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
            };
            let client_verifier = ClientVerifier {
                dns_resolver,
                tlog_client,
                cache: None,
                failure_policy: FailurePolicy::FailClosed,
                trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
            };

            AnsVerifier {
                server_verifier,
                client_verifier,
                #[cfg(feature = "rustls")]
                private_ca_pem: None,
                scitt_config: Some(ScittConfig::new().with_tier_policy(tier_policy)),
                scitt_key_store: Some(Arc::new(RefreshableKeyStore::from_static(
                    (*key_store).clone(),
                ))),
                scitt_verification_cache: None,
            }
        }

        fn make_valid_token(signing_key: &SigningKey, server_fp: &str) -> Vec<u8> {
            let payload = build_cbor_payload(
                &nil_uuid(),
                "ACTIVE",
                0,
                future_exp(),
                "ans://v1.0.0.agent.example.com",
                &[],
                &[(server_fp.to_string(), "X509-DV-SERVER".to_string())],
            );
            make_token(signing_key, &payload)
        }

        fn make_valid_identity_token(signing_key: &SigningKey, identity_fp: &str) -> Vec<u8> {
            let payload = build_cbor_payload(
                &nil_uuid(),
                "ACTIVE",
                0,
                future_exp(),
                "ans://v1.0.0.agent.example.com",
                &[(identity_fp.to_string(), "X509-OV-CLIENT".to_string())],
                &[],
            );
            make_token(signing_key, &payload)
        }

        #[tokio::test]
        async fn scitt_only_builder_needs_signing_keys_but_not_badge_hosts() {
            let (_, store) = make_key_and_store(1);
            AnsVerifier::builder()
                .dns_resolver(Arc::new(MockDnsResolver::new()))
                .tlog_client(Arc::new(MockTransparencyLogClient::new()))
                .scitt_config(ScittConfig::new().with_tier_policy(ScittTierPolicy::RequireScitt))
                .scitt_key_store(Arc::new(store))
                .build()
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn scitt_crypto_and_outcome_caches_do_not_cross_trust_scopes() {
            let (signing_key, trusted) = make_key_and_store(1);
            let (_, untrusted) = make_key_and_store(2);
            let payload = build_cbor_payload(
                &nil_uuid(),
                "ACTIVE",
                0,
                future_exp(),
                "ans://v1.0.0.agent.example.com",
                &[],
                &[
                    (test_fp(), "X509-DV-SERVER".into()),
                    (test_fp2(), "X509-DV-SERVER".into()),
                ],
            );
            let headers = ScittHeaders {
                status_token: Some(make_token(&signing_key, &payload)),
                receipt: None,
            };
            let cache = crate::scitt::ScittVerificationCache::new(10);
            let trusted = Arc::new(RefreshableKeyStore::from_static(trusted));
            let untrusted = Arc::new(RefreshableKeyStore::from_static(untrusted));
            let config = ScittConfig::new().with_tier_policy(ScittTierPolicy::RequireScitt);
            let cert = create_test_cert_identity("agent.example.com", &test_fp());
            for _ in 0..2 {
                let outcome = AnsVerifier::try_scitt_verification(
                    &cert,
                    &headers,
                    &trusted,
                    &config,
                    ScittPeer::Server(&Fqdn::new("agent.example.com").unwrap()),
                    Some(&cache),
                )
                .await
                .unwrap();
                assert!(outcome.is_success(), "{outcome:?}");
            }
            // The first certificate exercises Layer 2; the second would hit
            // only the token cache if its key ignored the trust configuration.
            for fingerprint in [test_fp(), test_fp2()] {
                let cert = create_test_cert_identity("agent.example.com", &fingerprint);
                let outcome = AnsVerifier::try_scitt_verification(
                    &cert,
                    &headers,
                    &untrusted,
                    &config,
                    ScittPeer::Server(&Fqdn::new("agent.example.com").unwrap()),
                    Some(&cache),
                )
                .await
                .unwrap();
                assert!(
                    matches!(
                        outcome,
                        VerificationOutcome::ScittError(ScittError::UnknownKeyId(_))
                    ),
                    "{outcome:?}"
                );
            }
        }

        fn receipt_for_peer(key: &SigningKey) -> Vec<u8> {
            use ciborium::Value as C;
            let mut protected: C =
                ciborium::de::from_reader(build_protected_bytes(key).as_slice()).unwrap();
            if let C::Map(pairs) = &mut protected {
                pairs.push((C::Integer(395.into()), C::Integer(1.into())));
            }
            let mut protected_bytes = Vec::new();
            ciborium::ser::into_writer(&protected, &mut protected_bytes).unwrap();
            let payload=serde_json_canonicalizer::to_vec(&serde_json::json!({"ansId":Uuid::nil(),"ansName":"ans://v1.0.0.agent.example.com","agent":{"host":"agent.example.com"}})).unwrap();
            let digest = compute_sig_structure_digest(&protected_bytes, &payload).unwrap();
            let (signature, _): (p256::ecdsa::Signature, _) = key.sign_prehash(&digest).unwrap();
            let proof = C::Map(vec![
                (C::Integer((-1).into()), C::Integer(1.into())),
                (C::Integer((-2).into()), C::Integer(0.into())),
                (C::Integer((-3).into()), C::Array(vec![])),
            ]);
            let cose = C::Array(vec![
                C::Bytes(protected_bytes),
                C::Map(vec![(C::Integer(396.into()), proof)]),
                C::Bytes(payload),
                C::Bytes(signature.to_bytes().to_vec()),
            ]);
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&cose, &mut bytes).unwrap();
            bytes
        }

        #[tokio::test]
        async fn partial_and_complete_artifacts_share_the_trust_scoped_receipt_cache() {
            let (key, store) = make_key_and_store(1);
            let receipt = receipt_for_peer(&key);
            let hash = store.artifact_cache_key(&receipt);
            let mut verifier = make_verifier_with_scitt(
                "agent.example.com",
                &test_fp(),
                Arc::new(store),
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cache = Arc::new(crate::scitt::ScittVerificationCache::default());
            verifier.scitt_verification_cache = Some(cache.clone());
            let cert = create_test_cert_identity("agent.example.com", &test_fp());
            let headers = ScittHeaders::new(Some(receipt.clone()), None);
            assert!(
                verifier
                    .verify_server_with_scitt("agent.example.com", &cert, &headers)
                    .await
                    .is_success()
            );
            let cached = cache
                .get_verified_receipt(&hash)
                .await
                .expect("receipt-only path caches verified evidence");
            let headers = ScittHeaders::new(
                Some(receipt.clone()),
                Some(make_valid_token(&key, &test_fp())),
            );
            assert!(
                verifier
                    .verify_server_with_scitt("agent.example.com", &cert, &headers)
                    .await
                    .is_success()
            );
            assert!(Arc::ptr_eq(
                &cached,
                &cache.get_verified_receipt(&hash).await.unwrap()
            ));
            let (_, untrusted) = make_key_and_store(2);
            assert!(matches!(
                AnsVerifier::verify_receipt_with_refresh(
                    &receipt,
                    &RefreshableKeyStore::from_static(untrusted),
                    Some(&cache)
                )
                .await,
                Err(ScittError::UnknownKeyId(_))
            ));
            let mut corrupt = receipt;
            *corrupt.last_mut().unwrap() ^= 1;
            let keys = verifier.scitt_key_store.as_ref().unwrap();
            let hash = keys.current_snapshot().await.artifact_cache_key(&corrupt);
            for _ in 0..2 {
                assert!(
                    AnsVerifier::verify_receipt_with_refresh(&corrupt, keys, Some(&cache))
                        .await
                        .is_err()
                );
            }
            assert!(cache.get_verified_receipt(&hash).await.is_none());
        }

        #[tokio::test]
        async fn receipt_refresh_caches_only_under_the_refreshed_trust_scope() {
            let (key, _) = make_key_and_store(2);
            let (_, initial) = make_key_and_store(1);
            let receipt = receipt_for_peer(&key);
            let old_hash = initial.artifact_cache_key(&receipt);
            let der = key.verifying_key().to_public_key_der().unwrap();
            let hash = Sha256::digest(der.as_bytes());
            let root = format!(
                "tl.example.com+{}+{}",
                hex::encode(&hash[..4]),
                BASE64_STANDARD.encode(der.as_bytes())
            );
            let client = crate::scitt::MockScittClient::new().with_root_keys(vec![root]);
            let store = RefreshableKeyStore::new(initial, Arc::new(client));
            let cache = crate::scitt::ScittVerificationCache::default();
            let (first, new_hash) =
                AnsVerifier::verify_receipt_with_refresh(&receipt, &store, Some(&cache))
                    .await
                    .unwrap();
            assert_ne!(old_hash, new_hash);
            assert!(cache.get_verified_receipt(&old_hash).await.is_none());
            let (second, _) =
                AnsVerifier::verify_receipt_with_refresh(&receipt, &store, Some(&cache))
                    .await
                    .unwrap();
            assert!(Arc::ptr_eq(&first, &second));
        }

        // ── ScittConfig / ScittTierPolicy tests ─────────────────────────

        #[test]
        fn scitt_config_default() {
            let config = ScittConfig::default();
            assert!(matches!(
                config.tier_policy,
                ScittTierPolicy::ScittWithBadgeFallback
            ));
            assert_eq!(config.clock_skew_tolerance, Duration::from_secs(60));
        }

        #[test]
        fn scitt_config_builder_chain() {
            let config = ScittConfig::new()
                .with_tier_policy(ScittTierPolicy::RequireScitt)
                .with_clock_skew(Duration::from_secs(120));
            assert!(matches!(config.tier_policy, ScittTierPolicy::RequireScitt));
            assert_eq!(config.clock_skew_tolerance, Duration::from_secs(120));
        }

        // ── VerificationOutcome SCITT variants ──────────────────────────

        #[test]
        fn scitt_verified_is_success() {
            let (signing_key, store) = make_key_and_store(1);
            let token_bytes = make_valid_token(&signing_key, &test_fp());
            let verified =
                verify_status_token(&token_bytes, &store, Duration::from_secs(0)).unwrap();

            let outcome = VerificationOutcome::ScittVerified {
                status_token: verified,
                tier: ans_types::VerificationTier::FullScitt,
                matched_fingerprint: CertFingerprint::parse(&test_fp()).unwrap(),
                badge: None,
            };
            assert!(outcome.is_success());
            assert!(!outcome.is_not_ans_agent());
        }

        #[test]
        fn scitt_verified_badge_accessor_with_badge() {
            let (signing_key, store) = make_key_and_store(1);
            let token_bytes = make_valid_token(&signing_key, &test_fp());
            let verified =
                verify_status_token(&token_bytes, &store, Duration::from_secs(0)).unwrap();

            let badge = create_test_badge("agent.example.com", "v1.0.0", &test_fp(), "SHA256:aaa");
            let outcome = VerificationOutcome::ScittVerified {
                status_token: verified,
                tier: ans_types::VerificationTier::FullScitt,
                matched_fingerprint: CertFingerprint::parse(&test_fp()).unwrap(),
                badge: Some(badge),
            };
            assert!(outcome.badge().is_some());
        }

        #[test]
        fn scitt_verified_badge_accessor_without_badge() {
            let (signing_key, store) = make_key_and_store(1);
            let token_bytes = make_valid_token(&signing_key, &test_fp());
            let verified =
                verify_status_token(&token_bytes, &store, Duration::from_secs(0)).unwrap();

            let outcome = VerificationOutcome::ScittVerified {
                status_token: verified,
                tier: ans_types::VerificationTier::StatusTokenVerified,
                matched_fingerprint: CertFingerprint::parse(&test_fp()).unwrap(),
                badge: None,
            };
            assert!(outcome.badge().is_none());
        }

        #[test]
        fn scitt_error_is_not_success() {
            let outcome = VerificationOutcome::ScittError(ScittError::SignatureInvalid);
            assert!(!outcome.is_success());
        }

        #[test]
        fn scitt_error_into_result() {
            let outcome = VerificationOutcome::ScittError(ScittError::SignatureInvalid);
            let result = outcome.into_result();
            assert!(result.is_err());
        }

        #[test]
        fn scitt_verified_into_scitt_result_with_badge() {
            let (signing_key, store) = make_key_and_store(1);
            let token_bytes = make_valid_token(&signing_key, &test_fp());
            let verified =
                verify_status_token(&token_bytes, &store, Duration::from_secs(0)).unwrap();
            let badge = create_test_badge("agent.example.com", "v1.0.0", &test_fp(), "SHA256:aaa");

            let outcome = VerificationOutcome::ScittVerified {
                status_token: verified,
                tier: ans_types::VerificationTier::FullScitt,
                matched_fingerprint: CertFingerprint::parse(&test_fp()).unwrap(),
                badge: Some(badge),
            };
            let result = outcome.into_scitt_result();
            assert!(result.is_ok());
            assert!(result.unwrap().is_some());
        }

        #[test]
        fn scitt_verified_into_scitt_result_without_badge() {
            let (signing_key, store) = make_key_and_store(1);
            let token_bytes = make_valid_token(&signing_key, &test_fp());
            let verified =
                verify_status_token(&token_bytes, &store, Duration::from_secs(0)).unwrap();

            let outcome = VerificationOutcome::ScittVerified {
                status_token: verified,
                tier: ans_types::VerificationTier::StatusTokenVerified,
                matched_fingerprint: CertFingerprint::parse(&test_fp()).unwrap(),
                badge: None,
            };
            // into_scitt_result is consistent with is_success(): both say "success"
            let result = outcome.into_scitt_result();
            assert!(result.is_ok());
            assert!(result.unwrap().is_none());
        }

        #[test]
        fn scitt_error_into_scitt_result() {
            let outcome = VerificationOutcome::ScittError(ScittError::SignatureInvalid);
            let result = outcome.into_scitt_result();
            assert!(result.is_err());
        }

        // ── verify_server_with_scitt ────────────────────────────────────

        #[tokio::test]
        async fn scitt_server_falls_back_without_receipt() {
            let fp = test_fp();
            let (signing_key, store) = make_key_and_store(1);
            let store = Arc::new(store);
            let token_bytes = make_valid_token(&signing_key, &fp);
            let token_b64 = BASE64_STANDARD.encode(&token_bytes);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::from_base64(None, Some(&token_b64)).unwrap();

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            assert!(outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::Verified { .. }));
        }

        #[tokio::test]
        async fn scitt_server_no_headers_fallback_to_badge() {
            let fp = test_fp();
            let (_, store) = make_key_and_store(1);
            let store = Arc::new(store);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::new(None, None);

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            // Should fall back to badge and succeed
            assert!(outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::Verified { .. }));
        }

        #[tokio::test]
        async fn scitt_server_no_headers_require_scitt_fails() {
            let fp = test_fp();
            let (_, store) = make_key_and_store(1);
            let store = Arc::new(store);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::RequireScitt,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::new(None, None);

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            assert!(!outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::ScittError(_)));
        }

        #[tokio::test]
        async fn scitt_server_corrupt_token_rejects() {
            let fp = test_fp();
            let (_, store) = make_key_and_store(1);
            let store = Arc::new(store);
            // Valid base64 but garbage COSE
            let bad_token_b64 = BASE64_STANDARD.encode(b"not-a-cose-structure");

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::from_base64(None, Some(&bad_token_b64)).unwrap();

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            // Present but corrupt → hard reject, NOT badge fallback
            assert!(!outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::ScittError(_)));
        }

        #[tokio::test]
        async fn scitt_server_fingerprint_mismatch() {
            let fp = test_fp();
            let different_fp = test_fp2();
            let (signing_key, store) = make_key_and_store(1);
            let store = Arc::new(store);
            // Token lists fp, but cert has different_fp
            let token_bytes = make_valid_token(&signing_key, &fp);
            let token_b64 = BASE64_STANDARD.encode(&token_bytes);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cert = create_test_cert_identity("agent.example.com", &different_fp);
            let headers = ScittHeaders::from_base64(None, Some(&token_b64)).unwrap();

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            assert!(!outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::ScittError(_)));
        }

        #[tokio::test]
        async fn scitt_server_expired_token_with_headers_rejects() {
            let fp = test_fp();
            let (signing_key, store) = make_key_and_store(1);
            let store = Arc::new(store);
            // Build an expired token
            let payload = build_cbor_payload(
                &nil_uuid(),
                "ACTIVE",
                0,
                past_exp(),
                "ans://v1.0.0.agent.example.com",
                &[],
                &[(fp.clone(), "X509-DV-SERVER".to_string())],
            );
            let token_bytes = make_token(&signing_key, &payload);
            let token_b64 = BASE64_STANDARD.encode(&token_bytes);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::from_base64(None, Some(&token_b64)).unwrap();

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            // Headers present + expired token = hard reject (no badge fallback)
            assert!(!outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::ScittError(_)));
        }

        #[tokio::test]
        async fn scitt_server_expired_token_require_scitt_fails() {
            let fp = test_fp();
            let (signing_key, store) = make_key_and_store(1);
            let store = Arc::new(store);
            let payload = build_cbor_payload(
                &nil_uuid(),
                "ACTIVE",
                0,
                past_exp(),
                "ans://v1.0.0.agent.example.com",
                &[],
                &[(fp.clone(), "X509-DV-SERVER".to_string())],
            );
            let token_bytes = make_token(&signing_key, &payload);
            let token_b64 = BASE64_STANDARD.encode(&token_bytes);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::RequireScitt,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::from_base64(None, Some(&token_b64)).unwrap();

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            // RequireScitt + expired = hard fail
            assert!(!outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::ScittError(_)));
        }

        #[tokio::test]
        async fn scitt_server_terminal_status_rejects() {
            let fp = test_fp();
            let (signing_key, store) = make_key_and_store(1);
            let store = Arc::new(store);
            // Token with REVOKED status
            let payload = build_cbor_payload(
                &nil_uuid(),
                "REVOKED",
                0,
                future_exp(),
                "ans://v1.0.0.agent.example.com",
                &[],
                &[(fp.clone(), "X509-DV-SERVER".to_string())],
            );
            let token_bytes = make_token(&signing_key, &payload);
            let token_b64 = BASE64_STANDARD.encode(&token_bytes);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::from_base64(None, Some(&token_b64)).unwrap();

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            // Terminal status = hard reject even with fallback policy
            assert!(!outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::ScittError(_)));
        }

        #[tokio::test]
        async fn scitt_server_badge_enhancement_policy() {
            let fp = test_fp();
            let (signing_key, store) = make_key_and_store(1);
            let store = Arc::new(store);
            let token_bytes = make_valid_token(&signing_key, &fp);
            let token_b64 = BASE64_STANDARD.encode(&token_bytes);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::BadgeWithScittEnhancement,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::from_base64(None, Some(&token_b64)).unwrap();

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            // A valid token without a receipt uses the verified badge.
            assert!(outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::Verified { .. }));
        }

        #[tokio::test]
        async fn scitt_server_badge_enhancement_no_headers() {
            let fp = test_fp();
            let (_, store) = make_key_and_store(1);
            let store = Arc::new(store);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                store,
                ScittTierPolicy::BadgeWithScittEnhancement,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::new(None, None);

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            // No SCITT headers → badge result only
            assert!(outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::Verified { .. }));
        }

        // ── verify_client_with_scitt ────────────────────────────────────

        #[tokio::test]
        async fn scitt_client_no_headers_fallback_to_badge() {
            let identity_fp = test_fp2(); // identity cert fingerprint
            let (_, store) = make_key_and_store(1);
            let store = Arc::new(store);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &test_fp(), // server cert fp in badge
                store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            // Client cert with URI SAN for mTLS
            let cert = CertIdentity {
                common_name: Some("agent.example.com".to_string()),
                dns_sans: vec!["agent.example.com".to_string()],
                uri_sans: vec!["ans://v1.0.0.agent.example.com".to_string()],
                fingerprint: CertFingerprint::parse(&identity_fp).unwrap(),
                raw_der: None,
                spki_der: None,
            };
            let headers = ScittHeaders::new(None, None);

            let outcome = verifier.verify_client_with_scitt(&cert, &headers).await;
            // No SCITT headers → falls back to badge client verification.
            // Client verification tries to match identity cert fingerprint against
            // the badge's identity_cert fingerprint.
            // Our test badge uses "SHA256:00...00" as identity_fp, so this will
            // either match or not depending on the badge setup.
            // The key thing is it falls back (not ScittError).
            assert!(!matches!(outcome, VerificationOutcome::ScittError(_)));
        }

        #[tokio::test]
        async fn scitt_client_no_headers_require_scitt_fails() {
            let identity_fp = test_fp2();
            let (_, store) = make_key_and_store(1);
            let store = Arc::new(store);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &test_fp(),
                store,
                ScittTierPolicy::RequireScitt,
            );
            let cert = CertIdentity {
                common_name: Some("agent.example.com".to_string()),
                dns_sans: vec![],
                uri_sans: vec!["ans://v1.0.0.agent.example.com".to_string()],
                fingerprint: CertFingerprint::parse(&identity_fp).unwrap(),
                raw_der: None,
                spki_der: None,
            };
            let headers = ScittHeaders::new(None, None);

            let outcome = verifier.verify_client_with_scitt(&cert, &headers).await;
            assert!(!outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::ScittError(_)));
        }

        #[tokio::test]
        async fn scitt_client_verification_success_with_token() {
            let identity_fp = test_fp2();
            let (signing_key, store) = make_key_and_store(1);
            let store = Arc::new(store);
            let token_bytes = make_valid_identity_token(&signing_key, &identity_fp);
            let token_b64 = BASE64_STANDARD.encode(&token_bytes);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &test_fp(),
                store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cert = CertIdentity {
                common_name: Some("agent.example.com".to_string()),
                dns_sans: vec!["agent.example.com".to_string()],
                uri_sans: vec!["ans://v1.0.0.agent.example.com".to_string()],
                fingerprint: CertFingerprint::parse(&identity_fp).unwrap(),
                raw_der: None,
                spki_der: None,
            };
            let headers = ScittHeaders::from_base64(None, Some(&token_b64)).unwrap();

            let outcome = verifier.verify_client_with_scitt(&cert, &headers).await;
            assert!(outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::Verified { .. }));
        }

        // ── Builder extensions ──────────────────────────────────────────

        #[test]
        fn builder_scitt_config_sets_field() {
            let builder = AnsVerifier::builder()
                .trusted_ra_domains(["tlog.example.com"])
                .scitt_config(ScittConfig::new().with_tier_policy(ScittTierPolicy::RequireScitt));
            assert!(builder.scitt_config.is_some());
            assert!(matches!(
                builder.scitt_config.unwrap().tier_policy,
                ScittTierPolicy::RequireScitt
            ));
        }

        #[test]
        fn builder_scitt_key_store_sets_field() {
            let (_, store) = make_key_and_store(1);
            let builder = AnsVerifier::builder()
                .trusted_ra_domains(["tlog.example.com"])
                .scitt_key_store(Arc::new(store));
            assert!(builder.scitt_key_store.is_some());
        }

        #[test]
        fn builder_debug_includes_scitt() {
            let builder = AnsVerifier::builder()
                .trusted_ra_domains(["tlog.example.com"])
                .scitt_config(ScittConfig::default());
            let dbg = format!("{builder:?}");
            assert!(dbg.contains("has_scitt_config"));
            assert!(dbg.contains("true"));
        }

        // ── AnsVerifier debug with SCITT ────────────────────────────────

        #[test]
        fn verifier_debug_includes_scitt() {
            let fp = test_fp();
            let (_, store) = make_key_and_store(1);
            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                Arc::new(store),
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let dbg = format!("{verifier:?}");
            assert!(dbg.contains("has_scitt_config"));
        }

        // ── No key store graceful fallback ──────────────────────────────

        #[tokio::test]
        async fn scitt_no_key_store_falls_back_to_badge() {
            let fp = test_fp();
            let host = "agent.example.com";
            let badge = create_test_badge(host, "v1.0.0", &fp, "SHA256:aaa");
            let badge_url = "https://tlog.example.com/v1/agents/test-id";
            let dns_record = BadgeRecord {
                format_version: "ans-badge1".to_string(),
                version: Some(Version::new(1, 0, 0)),
                url: badge_url.to_string(),
            };
            let dns_resolver =
                Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
            let tlog_client =
                Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

            let server_verifier = ServerVerifier {
                dns_resolver: dns_resolver.clone(),
                tlog_client: tlog_client.clone(),
                cache: None,
                failure_policy: FailurePolicy::FailClosed,
                dane_policy: DanePolicy::Disabled,
                dane_port: 443,
                trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
            };
            let client_verifier = ClientVerifier {
                dns_resolver,
                tlog_client,
                cache: None,
                failure_policy: FailurePolicy::FailClosed,
                trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
            };

            // Config present, but NO key store
            let verifier = AnsVerifier {
                server_verifier,
                client_verifier,
                #[cfg(feature = "rustls")]
                private_ca_pem: None,
                scitt_config: Some(ScittConfig::default()),
                scitt_key_store: None,
                scitt_verification_cache: None,
            };

            let cert = create_test_cert_identity(host, &fp);
            let headers = ScittHeaders::from_base64(None, Some("aGVsbG8=")).unwrap();

            let outcome = verifier
                .verify_server_with_scitt(host, &cert, &headers)
                .await;
            // No key store → graceful badge fallback
            assert!(outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::Verified { .. }));
        }

        // ── No SCITT config passes through to badge ─────────────────────

        #[tokio::test]
        async fn scitt_no_config_passes_through() {
            let fp = test_fp();
            let host = "agent.example.com";
            let badge = create_test_badge(host, "v1.0.0", &fp, "SHA256:aaa");
            let badge_url = "https://tlog.example.com/v1/agents/test-id";
            let dns_record = BadgeRecord {
                format_version: "ans-badge1".to_string(),
                version: Some(Version::new(1, 0, 0)),
                url: badge_url.to_string(),
            };
            let dns_resolver =
                Arc::new(MockDnsResolver::new().with_records(host, vec![dns_record]));
            let tlog_client =
                Arc::new(MockTransparencyLogClient::new().with_badge(badge_url, badge));

            let server_verifier = ServerVerifier {
                dns_resolver: dns_resolver.clone(),
                tlog_client: tlog_client.clone(),
                cache: None,
                failure_policy: FailurePolicy::FailClosed,
                dane_policy: DanePolicy::Disabled,
                dane_port: 443,
                trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
            };
            let client_verifier = ClientVerifier {
                dns_resolver,
                tlog_client,
                cache: None,
                failure_policy: FailurePolicy::FailClosed,
                trusted_ra_domains: Some(HashSet::from(["tlog.example.com".to_string()])),
            };

            let verifier = AnsVerifier {
                server_verifier,
                client_verifier,
                #[cfg(feature = "rustls")]
                private_ca_pem: None,
                scitt_config: None,
                scitt_key_store: None,
                scitt_verification_cache: None,
            };

            let cert = create_test_cert_identity(host, &fp);
            let headers = ScittHeaders::from_base64(None, Some("aGVsbG8=")).unwrap();

            let outcome = verifier
                .verify_server_with_scitt(host, &cert, &headers)
                .await;
            // No SCITT config → pass-through to badge
            assert!(outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::Verified { .. }));
        }

        // ── Invalid FQDN ────────────────────────────────────────────────

        #[tokio::test]
        async fn scitt_server_invalid_fqdn() {
            let (_, store) = make_key_and_store(1);
            let store = Arc::new(store);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &test_fp(),
                store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cert = create_test_cert_identity("agent.example.com", &test_fp());
            let headers = ScittHeaders::new(None, None);

            let outcome = verifier.verify_server_with_scitt("", &cert, &headers).await;
            assert!(matches!(outcome, VerificationOutcome::ParseError(_)));
        }

        // ── Wrong key rejects ───────────────────────────────────────────

        #[tokio::test]
        async fn scitt_server_wrong_key_rejects() {
            let fp = test_fp();
            let (signing_key, _store) = make_key_and_store(1);
            let (_, wrong_store) = make_key_and_store(2); // Different key
            let wrong_store = Arc::new(wrong_store);

            let token_bytes = make_valid_token(&signing_key, &fp);
            let token_b64 = BASE64_STANDARD.encode(&token_bytes);

            let verifier = make_verifier_with_scitt(
                "agent.example.com",
                &fp,
                wrong_store,
                ScittTierPolicy::ScittWithBadgeFallback,
            );
            let cert = create_test_cert_identity("agent.example.com", &fp);
            let headers = ScittHeaders::from_base64(None, Some(&token_b64)).unwrap();

            let outcome = verifier
                .verify_server_with_scitt("agent.example.com", &cert, &headers)
                .await;
            // Wrong key → crypto failure → hard reject (not fallback)
            assert!(!outcome.is_success());
            assert!(matches!(outcome, VerificationOutcome::ScittError(_)));
        }
    }
}
