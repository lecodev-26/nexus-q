//! Hybrid TLS 1.3 termination for `nexusq-server` (issue #236).
//!
//! v1 scope, as decided by Manuel on 2026-12-10:
//!
//! * In-process termination with `axum-server` + `rustls` (aws-lc-rs provider).
//!   The manual `tokio-rustls` accept loop is only a fallback and is not used.
//! * TLS 1.3 only. TLS 1.2-only clients cannot connect when TLS is on.
//! * Classical certificates only (Ed25519, ECDSA P-256/P-384, RSA-2048+),
//!   loaded from operator-supplied PEM files. ML-DSA certificates are
//!   rejected here on purpose: no standard client can verify them yet, and
//!   they are a follow-up, not part of this implementation. ECDSA
//!   certificates on any other curve (P-521, secp256k1, ...) are rejected
//!   explicitly: the named curve is checked, not just the key algorithm.
//! * Key exchange groups pinned explicitly in code, hybrid first:
//!   `X25519MLKEM768`, `X25519`, `SECP256R1`, `SECP384R1`. Pure ML-KEM
//!   groups are never offered (no classical fallback inside the group).
//! * The private key file must not be readable by other users. On Unix the
//!   server checks the file mode (`0400`/`0600`) and refuses to start
//!   otherwise; a warning is not enough: this server refuses unsafe
//!   defaults. On Windows the server cannot inspect file ACLs — there is
//!   no standard-library API for them, and a Win32 security-descriptor
//!   check would be a large block of unsafe code that this project's
//!   Linux-only CI could never exercise — so no startup check runs there
//!   and the operator must restrict the key file with ACLs so only the
//!   service identity and administrators can read it (see
//!   `docs/SERVER.md` and `docs/DEPLOYMENT.md`).
//! * No client authentication (mTLS is out of scope); bearer auth is
//!   unchanged. No key material is ever logged.
//!
//! The negotiated key exchange group is not exposed by rustls 0.23 through
//! its public connection API, so it cannot be read from the server side.
//! It is verified from the client side and from packet capture instead
//! (see `scripts/tls-interop/`).

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use rustls::{
    crypto::{
        CryptoProvider,
        aws_lc_rs::{default_provider, kx_group},
    },
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    version::TLS13,
};
use sha2::{Digest, Sha256};
use x509_cert::der::{Decode, asn1::ObjectIdentifier};

/// Key exchange groups offered by the server, in preference order.
/// Hybrid first: a client without ML-KEM support negotiates plain
/// `X25519`, so classical clients keep working.
pub fn hybrid_kx_groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ]
}

/// Display names of [`hybrid_kx_groups`], in the same order, for the
/// `/health` response. Kept in sync with it by unit test.
pub const KX_GROUP_NAMES: &[&str] = &["X25519MLKEM768", "X25519", "SECP256R1", "SECP384R1"];

/// OIDs of the signature algorithms accepted for the server certificate
/// (subject public key algorithm, from the leaf certificate's SPKI).
const OID_ED25519: &str = "1.3.101.112";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";

/// ML-DSA SPKI OIDs (ML-DSA-44/65/87). Rejected in v1 on purpose; see
/// the module docs. They may become an experimental follow-up.
const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";

/// Named-curve OIDs accepted for ECDSA server certificates (v1).
/// P-256 (secp256r1) and P-384 (secp384r1) only. Every other curve —
/// P-521 (1.3.132.0.35), secp256k1 (1.3.132.0.10), brainpool, ... —
/// is rejected explicitly by [`check_ec_curve`].
const OID_EC_P256: &str = "1.2.840.10045.3.1.7";
const OID_EC_P384: &str = "1.3.132.0.34";

/// Minimum RSA modulus size accepted for the server certificate (bits).
const MIN_RSA_BITS: usize = 2048;

/// What the `/health` endpoint reports about TLS.
#[derive(Clone, Debug, serde::Serialize)]
pub struct TlsInfo {
    /// Whether the server is serving HTTPS.
    pub enabled: bool,
    /// Negotiated TLS version when enabled (`"tls1.3"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<&'static str>,
    /// Key exchange groups offered, in preference order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kx_groups: Vec<&'static str>,
    /// SHA-256 fingerprint (hex) of the leaf certificate. Never key material.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
}

impl TlsInfo {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            version: None,
            kx_groups: Vec::new(),
            cert_sha256: None,
        }
    }

    fn enabled(cert_sha256: String) -> Self {
        Self {
            enabled: true,
            version: Some("tls1.3"),
            kx_groups: KX_GROUP_NAMES.to_vec(),
            cert_sha256: Some(cert_sha256),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read TLS file {path}: {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("certificate file {path} contains no PEM certificate")]
    EmptyCertificateChain { path: PathBuf },
    #[error("cannot parse private key in {0}: {1}")]
    InvalidPrivateKey(PathBuf, String),
    #[error("cannot parse certificate in {0}: {1}")]
    InvalidCertificate(PathBuf, String),
    #[error(
        "private key file {path} is readable by other users (mode {mode:04o}); \
         set it to 0600 or 0400 so only the server owner can read it"
    )]
    WorldReadableKey { path: PathBuf, mode: u32 },
    #[error(
        "server certificate uses key algorithm {oid}, which is not accepted in v1; \
         use Ed25519, ECDSA P-256/P-384 or RSA-2048+"
    )]
    UnsupportedKeyAlgorithm { oid: String },
    #[error(
        "server certificate uses ECDSA curve {oid}, which is not accepted in v1; \
         use P-256 (1.2.840.10045.3.1.7) or P-384 (1.3.132.0.34)"
    )]
    UnsupportedEcCurve { oid: String },
    #[error(
        "server certificate uses ML-DSA ({oid}); ML-DSA certificates are not \
         supported in v1 because no standard client can verify them yet. \
         Use a classical Ed25519/ECDSA/RSA certificate instead"
    )]
    MlDsaCertificate { oid: String },
    #[error("RSA server key is only {bits} bits; at least {MIN_RSA_BITS} bits are required")]
    RsaKeyTooSmall { bits: usize },
    #[error("private key does not match the server certificate")]
    KeyMismatch,
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Load a TLS server configuration from PEM files.
///
/// Fails fast on every problem: unreadable files, empty chains, unparsable
/// keys, a key that does not match the certificate, an unsupported (or
/// ML-DSA) certificate key algorithm, an ECDSA certificate on a curve
/// other than P-256/P-384, an RSA key below 2048 bits, and a private key
/// file readable by other users (Unix only — see `check_key_permissions`).
pub fn load_tls_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Arc<rustls::ServerConfig>, TlsInfo), TlsError> {
    check_key_permissions(key_path)?;

    let cert_bytes = fs::read(cert_path).map_err(|source| TlsError::ReadFile {
        path: cert_path.to_path_buf(),
        source,
    })?;
    let key_bytes = fs::read(key_path).map_err(|source| TlsError::ReadFile {
        path: key_path.to_path_buf(),
        source,
    })?;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<_, _>>()
        .map_err(|err| TlsError::InvalidCertificate(cert_path.to_path_buf(), err.to_string()))?;
    if certs.is_empty() {
        return Err(TlsError::EmptyCertificateChain {
            path: cert_path.to_path_buf(),
        });
    }
    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|err| TlsError::InvalidPrivateKey(key_path.to_path_buf(), err.to_string()))?;

    check_leaf_key_algorithm(cert_path, &certs[0])?;

    let provider = CryptoProvider {
        kx_groups: hybrid_kx_groups(),
        ..default_provider()
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(TlsError::Rustls)?
        .with_no_client_auth()
        .with_single_cert(certs.clone(), key)
        .map_err(|err| match err {
            rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) => {
                TlsError::KeyMismatch
            }
            other => TlsError::Rustls(other),
        })?;
    let mut config = config;
    // axum-server's `RustlsConfig::from_config` does not set ALPN for us.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let fingerprint = hex::encode(Sha256::digest(certs[0].as_ref()));
    Ok((Arc::new(config), TlsInfo::enabled(fingerprint)))
}

/// Refuse to start if the private key file can be read by other users.
///
/// Unix only: the file mode is checked (`0400`/`0600`). There is no
/// equivalent check on other platforms (see below).
#[cfg(unix)]
fn check_key_permissions(path: &Path) -> Result<(), TlsError> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::metadata(path).map_err(|source| TlsError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let mode = metadata.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(TlsError::WorldReadableKey {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

/// No permission check on non-Unix platforms.
///
/// Deliberately no Windows check here: the standard library exposes no
/// ACL API, and a Win32 security-descriptor inspection (GetNamedSecurityInfo
/// + DACL walk via `windows-sys`) would be a large block of unsafe code
/// that cannot be tested in this environment — the sandbox has no Windows
/// target installed and the project's CI runs Linux only, so the check
/// could never be exercised anywhere in the pipeline. A check that is
/// wrong is worse than no check: it would either refuse valid Windows
/// deployments (inherited SYSTEM/Administrators ACEs are normal there)
/// or silently pass insecure ones. On Windows the operator must restrict
/// the key file with ACLs so only the service identity and administrators
/// can read it; see `docs/SERVER.md` and `docs/DEPLOYMENT.md`. Nothing
/// in the docs or in error messages claims equivalent protection on all
/// platforms.
#[cfg(not(unix))]
fn check_key_permissions(_path: &Path) -> Result<(), TlsError> {
    Ok(())
}

/// Check the leaf certificate's subject public key algorithm.
///
/// Only classical algorithms are accepted in v1. ML-DSA is rejected with
/// its own error so the operator gets a clear explanation instead of a
/// generic "unsupported algorithm". For ECDSA the named curve is checked
/// explicitly: accepting `id-ecPublicKey` alone would also accept P-521,
/// secp256k1 and any other curve.
fn check_leaf_key_algorithm(cert_path: &Path, leaf: &CertificateDer<'_>) -> Result<(), TlsError> {
    let cert = x509_cert::Certificate::from_der(leaf.as_ref())
        .map_err(|err| TlsError::InvalidCertificate(cert_path.to_path_buf(), err.to_string()))?;
    let spki = cert.tbs_certificate().subject_public_key_info();
    let oid = spki.algorithm.oid.to_string();
    match oid.as_str() {
        OID_ED25519 => Ok(()),
        OID_EC_PUBLIC_KEY => check_ec_curve(spki),
        OID_RSA_ENCRYPTION => {
            let bits = rsa_modulus_bits(spki).ok_or_else(|| {
                TlsError::InvalidCertificate(
                    cert_path.to_path_buf(),
                    "cannot read RSA public key from certificate".to_string(),
                )
            })?;
            if bits < MIN_RSA_BITS {
                return Err(TlsError::RsaKeyTooSmall { bits });
            }
            Ok(())
        }
        OID_ML_DSA_44 | OID_ML_DSA_65 | OID_ML_DSA_87 => Err(TlsError::MlDsaCertificate { oid }),
        _ => Err(TlsError::UnsupportedKeyAlgorithm { oid }),
    }
}

/// Check the named curve of an ECDSA certificate's public key.
///
/// Only P-256 and P-384 are accepted in v1. Any other named curve
/// (P-521, secp256k1, brainpool, ...), explicit parameters instead of a
/// named curve, or missing parameters are rejected.
fn check_ec_curve(spki: &x509_cert::SubjectPublicKeyInfo) -> Result<(), TlsError> {
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.decode_as::<ObjectIdentifier>().ok())
        .map(|oid| oid.to_string());
    match curve.as_deref() {
        Some(OID_EC_P256) | Some(OID_EC_P384) => Ok(()),
        Some(oid) => Err(TlsError::UnsupportedEcCurve {
            oid: oid.to_string(),
        }),
        None => Err(TlsError::UnsupportedEcCurve {
            oid: "missing or explicit parameters (not a named curve)".to_string(),
        }),
    }
}

/// Bit length of an RSA modulus, parsed from the SPKI public key bytes.
///
/// The public key is a DER `RSAPublicKey` (`SEQUENCE { INTEGER modulus,
/// INTEGER exponent }`). Returns `None` if the bytes do not parse.
fn rsa_modulus_bits(spki: &x509_cert::SubjectPublicKeyInfo) -> Option<usize> {
    let bytes = spki.subject_public_key.as_bytes()?;
    let mut offset = 0;
    if bytes.get(offset)? != &0x30 {
        return None; // not a SEQUENCE
    }
    offset += 1;
    let (_, consumed) = read_der_length(&bytes[offset..])?;
    offset += consumed;
    if bytes.get(offset)? != &0x02 {
        return None; // not an INTEGER
    }
    offset += 1;
    let (len, consumed) = read_der_length(&bytes[offset..])?;
    offset += consumed;
    let mut modulus = bytes.get(offset..offset + len)?;
    while modulus.first() == Some(&0) {
        modulus = &modulus[1..];
    }
    if modulus.is_empty() {
        return None;
    }
    Some(modulus.len() * 8 - modulus[0].leading_zeros() as usize)
}

/// Read a DER length at the start of `bytes`, returning `(length, bytes
/// consumed)`. Handles short and long form (up to 4 length bytes).
fn read_der_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if first & 0x80 == 0 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || bytes.len() < 1 + count {
        return None;
    }
    let mut length = 0usize;
    for byte in &bytes[1..1 + count] {
        length = (length << 8) | (*byte as usize);
    }
    Some((length, 1 + count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nexusq-server-tls-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Generate a self-signed test certificate + key with rcgen and write
    /// them to `dir` as `cert.pem` / `key.pem` (key with mode 0600).
    /// Returns the PEM strings.
    fn write_test_cert(
        dir: &Path,
        algorithm: &'static rcgen::SignatureAlgorithm,
    ) -> (String, String) {
        let key_pair = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        std::fs::write(dir.join("cert.pem"), cert_pem.as_bytes()).unwrap();
        let mut key_file = std::fs::File::create(dir.join("key.pem")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        key_file.write_all(key_pem.as_bytes()).unwrap();
        (cert_pem, key_pem)
    }

    #[test]
    fn hybrid_kx_groups_are_pinned_hybrid_first() {
        use rustls::NamedGroup;
        let groups = hybrid_kx_groups();
        assert_eq!(
            groups.iter().map(|g| g.name()).collect::<Vec<_>>(),
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
        assert_eq!(groups.len(), KX_GROUP_NAMES.len());
        assert_eq!(KX_GROUP_NAMES[0], "X25519MLKEM768");
    }

    #[test]
    fn valid_ed25519_certificate_loads_with_tls13_only() {
        let dir = test_dir("ed25519");
        write_test_cert(&dir, &rcgen::PKCS_ED25519);
        let (_config, info) = load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem"))
            .expect("valid Ed25519 cert must load");
        assert!(info.enabled);
        assert_eq!(info.version, Some("tls1.3"));
        assert_eq!(info.kx_groups, KX_GROUP_NAMES);
        assert!(info.cert_sha256.as_ref().unwrap().len() == 64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_ecdsa_and_rsa_certificates_load() {
        let dir = test_dir("ecdsa");
        write_test_cert(&dir, &rcgen::PKCS_ECDSA_P256_SHA256);
        load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem"))
            .expect("valid ECDSA P-256 cert must load");
        let _ = std::fs::remove_dir_all(&dir);

        let dir = test_dir("rsa");
        write_test_cert(&dir, &rcgen::PKCS_RSA_SHA256);
        load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem"))
            .expect("valid RSA cert must load");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_ecdsa_p384_certificate_loads() {
        let dir = test_dir("ecdsa-p384");
        write_test_cert(&dir, &rcgen::PKCS_ECDSA_P384_SHA384);
        load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem"))
            .expect("valid ECDSA P-384 cert must load");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ecdsa_p521_certificate_is_rejected() {
        let dir = test_dir("ecdsa-p521");
        write_test_cert(&dir, &rcgen::PKCS_ECDSA_P521_SHA512);
        let err = load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap_err();
        assert!(
            matches!(err, TlsError::UnsupportedEcCurve { ref oid } if oid == "1.3.132.0.35"),
            "expected UnsupportedEcCurve for P-521 (1.3.132.0.35), got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Self-signed secp256k1 certificate + key, generated once with the
    /// sandbox openssl CLI (rcgen cannot generate secp256k1 keys):
    /// `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp256k1
    ///  -keyout key.pem -out cert.pem -days 2 -nodes -subj "/CN=localhost"`
    const SECP256K1_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBkDCCATagAwIBAgIUCq1Uh4/E1I/aGeTTDc9cX1Dm2icwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMDE0MDczNFoXDTI2MTIxMjE0
MDczNFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFYwEAYHKoZIzj0CAQYFK4EEAAoD
QgAEDkTivyMrTmKrB/yapKGnB9dtOLDiwBsy9AVpIgWJ0MT71U8gUQ91F2wYJJEZ
1zbRt74sEQJg+3FF3J0lCpnKfaNpMGcwHQYDVR0OBBYEFLzunEhlfmSDbUIOH8YA
AitnuAmkMB8GA1UdIwQYMBaAFLzunEhlfmSDbUIOH8YAAitnuAmkMA8GA1UdEwEB
/wQFMAMBAf8wFAYDVR0RBA0wC4IJbG9jYWxob3N0MAoGCCqGSM49BAMCA0gAMEUC
IQDGBoy7LblKjl/qqeM0v5HbbuYrmAuig3bvkV7BJoCUXgIgNt5qF5q+UNFEX/HG
efCtJuBWJWwkonbzIlZYl8p4olA=
-----END CERTIFICATE-----
";
    const SECP256K1_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGEAgEAMBAGByqGSM49AgEGBSuBBAAKBG0wawIBAQQgOuf4DGtz0x2fcpOvtvPZ
2QlbIFBMY95B0p1OsrcVQxGhRANCAAQOROK/IytOYqsH/JqkoacH1204sOLAGzL0
BWkiBYnQxPvVTyBRD3UXbBgkkRnXNtG3viwRAmD7cUXcnSUKmcp9
-----END PRIVATE KEY-----
";

    #[test]
    fn ecdsa_secp256k1_certificate_is_rejected() {
        let dir = test_dir("ecdsa-k256");
        std::fs::write(dir.join("cert.pem"), SECP256K1_CERT_PEM.as_bytes()).unwrap();
        let mut key_file = std::fs::File::create(dir.join("key.pem")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        key_file.write_all(SECP256K1_KEY_PEM.as_bytes()).unwrap();
        let err = load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap_err();
        assert!(
            matches!(err, TlsError::UnsupportedEcCurve { ref oid } if oid == "1.3.132.0.10"),
            "expected UnsupportedEcCurve for secp256k1 (1.3.132.0.10), got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mismatched_key_is_rejected() {
        let dir = test_dir("mismatch");
        let (cert_pem, _) = write_test_cert(&dir, &rcgen::PKCS_ED25519);
        // A second, unrelated key.
        let other_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        std::fs::write(dir.join("cert2.pem"), cert_pem.as_bytes()).unwrap();
        let mut key_file = std::fs::File::create(dir.join("key2.pem")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("key2.pem"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        key_file
            .write_all(other_key.serialize_pem().as_bytes())
            .unwrap();
        let err = load_tls_config(&dir.join("cert2.pem"), &dir.join("key2.pem")).unwrap_err();
        assert!(
            matches!(err, TlsError::KeyMismatch),
            "expected KeyMismatch, got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn garbage_pem_is_rejected() {
        let dir = test_dir("garbage");
        std::fs::write(dir.join("cert.pem"), b"not a certificate").unwrap();
        std::fs::write(dir.join("key.pem"), b"not a key").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        assert!(load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn world_readable_key_is_refused() {
        let dir = test_dir("perms");
        write_test_cert(&dir, &rcgen::PKCS_ED25519);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o644))
                .unwrap();
            let err = load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap_err();
            assert!(
                matches!(err, TlsError::WorldReadableKey { .. }),
                "expected WorldReadableKey, got {err:?}"
            );
            std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o640))
                .unwrap();
            let err = load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap_err();
            assert!(
                matches!(err, TlsError::WorldReadableKey { .. }),
                "group-readable key must also be refused, got {err:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ml_dsa_certificate_is_rejected() {
        use core::str::FromStr;
        use core::time::Duration;
        use nexusq_x509::ml_dsa::{Generate, MlDsa65, SigningKey};
        use nexusq_x509::x509_cert::{name::Name, serial_number::SerialNumber};

        let dir = test_dir("mldsa");
        let signer = SigningKey::<MlDsa65>::generate();
        // The CABF root profile requires C, O and CN in the subject name.
        // RFC 4514 strings list RDNs most-specific-first, so the string
        // order is the reverse of the DER sequence order.
        let subject = Name::from_str("CN=NexusQ ML-DSA Test,O=NEXUS-Q,C=ES").unwrap();
        let validity = nexusq_x509::validity_for(Duration::from_secs(3600)).unwrap();
        let cert = nexusq_x509::issue_self_signed_ml_dsa65_root(
            subject,
            SerialNumber::from(1u32),
            validity,
            &signer,
        )
        .unwrap();
        let cert_pem = nexusq_x509::certificate_to_pem(&cert).unwrap();
        std::fs::write(dir.join("cert.pem"), cert_pem.as_bytes()).unwrap();
        // Any valid key: the loader must reject on the certificate first.
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut key_file = std::fs::File::create(dir.join("key.pem")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        key_file
            .write_all(key_pair.serialize_pem().as_bytes())
            .unwrap();
        let err = load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap_err();
        assert!(
            matches!(err, TlsError::MlDsaCertificate { .. }),
            "expected MlDsaCertificate, got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rsa_modulus_bits_parses_der() {
        use x509_cert::der::Decode;

        fn der_len(len: usize) -> Vec<u8> {
            if len < 128 {
                vec![len as u8]
            } else if len < 256 {
                vec![0x81, len as u8]
            } else {
                vec![0x82, (len >> 8) as u8, len as u8]
            }
        }

        fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            out.extend(der_len(content.len()));
            out.extend_from_slice(content);
            out
        }

        // RSAPublicKey with a 1024-bit modulus: SEQUENCE { INTEGER (0x00 +
        // 128 bytes, top byte 0x80 so the bit length is exactly 1024),
        // INTEGER 65537 }.
        let mut modulus = vec![0x00, 0x80];
        modulus.extend(std::iter::repeat_n(0x01, 127));
        let rsa_pub = der_tlv(
            0x30,
            &[der_tlv(0x02, &modulus), der_tlv(0x02, &[0x01, 0x00, 0x01])].concat(),
        );
        let bit_string = der_tlv(0x03, &[&[0x00], &rsa_pub[..]].concat());
        // AlgorithmIdentifier: rsaEncryption OID + NULL parameters.
        let alg_id = der_tlv(
            0x30,
            &[
                der_tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
                ),
                der_tlv(0x05, &[]),
            ]
            .concat(),
        );
        let spki_der = der_tlv(0x30, &[alg_id, bit_string].concat());
        let spki = x509_cert::SubjectPublicKeyInfo::from_der(&spki_der).unwrap();
        assert_eq!(rsa_modulus_bits(&spki), Some(1024));
    }
}
