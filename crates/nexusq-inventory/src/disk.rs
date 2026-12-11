//! Disk scan: certificates, keys and containers under explicit paths.
//!
//! Safety rules, per Manuel's decisions for issue #237:
//!
//! * Only paths the operator explicitly supplied are scanned. There is
//!   no default scan root and no full-disk walk.
//! * Private keys are classified by outer-structure metadata only:
//!   the PEM label and the algorithm identifier (plus the named curve
//!   for EC keys). The private component is never parsed, copied,
//!   logged or reported; buffers that may hold key material are
//!   zeroized on drop. RSA key size is therefore not reported from
//!   key files — it lives inside the private structure — and is read
//!   from the matching certificate instead.
//! * Encrypted containers (PKCS#12) are reported by format and never
//!   opened.
//! * Nothing is logged. Unreadable or skipped files are counted, not
//!   named. The report is the only output.

use std::{
    fs,
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use x509_cert::der::{Decode, asn1::ObjectIdentifier};
use zeroize::Zeroizing;

use crate::{
    cert, classify,
    model::{Classification, Detail, Finding, Priority, PrivateKeyInfo, Source},
};

/// Largest file the scanner will read. Certificates, keys and PEM
/// bundles are far below this; anything larger is not key material we
/// should pull into memory.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Recursion bound for directory walks.
const MAX_DEPTH: usize = 32;
/// Bound on files examined per run, so a huge tree cannot make the
/// scan unbounded.
const MAX_FILES: usize = 200_000;

/// Outcome of a disk scan.
pub(crate) struct DiskScan {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub files_skipped: usize,
}

/// Scan the given roots. A root may be a file or a directory.
/// `include_private_keys` false omits private keys entirely: private
/// PEM blocks are not even base64-decoded, and DER/OpenSSH key
/// structures are not examined.
pub(crate) fn scan_paths(roots: &[PathBuf], include_private_keys: bool, now_unix: i64) -> DiskScan {
    let mut scan = DiskScan {
        findings: Vec::new(),
        files_scanned: 0,
        files_skipped: 0,
    };
    for root in roots {
        scan_root(root, include_private_keys, now_unix, &mut scan);
    }
    scan
}

fn scan_root(root: &Path, include_private_keys: bool, now_unix: i64, scan: &mut DiskScan) {
    // An explicitly supplied root is followed even if it is a symlink:
    // the operator named it. Symlinks *inside* a tree are not followed.
    match fs::metadata(root) {
        Ok(meta) if meta.is_dir() => walk_dir(root, 0, include_private_keys, now_unix, scan),
        Ok(meta) if meta.is_file() => scan_file(root, include_private_keys, now_unix, scan),
        _ => scan.files_skipped += 1,
    }
}

fn walk_dir(
    dir: &Path,
    depth: usize,
    include_private_keys: bool,
    now_unix: i64,
    scan: &mut DiskScan,
) {
    if depth > MAX_DEPTH || scan.files_scanned + scan.files_skipped >= MAX_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        scan.files_skipped += 1;
        return;
    };
    // Deterministic order: reports should not depend on readdir order.
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if scan.files_scanned + scan.files_skipped >= MAX_FILES {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            scan.files_skipped += 1;
            continue;
        };
        if meta.file_type().is_symlink() {
            scan.files_skipped += 1;
        } else if meta.is_dir() {
            walk_dir(&path, depth + 1, include_private_keys, now_unix, scan);
        } else if meta.is_file() {
            scan_file(&path, include_private_keys, now_unix, scan);
        }
    }
}

fn scan_file(path: &Path, include_private_keys: bool, now_unix: i64, scan: &mut DiskScan) {
    let source = Source::Disk {
        path: path.display().to_string(),
    };
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // PKCS#12 containers are reported by format and never opened.
    if matches!(ext.as_str(), "p12" | "pfx" | "pkcs12") {
        scan.files_scanned += 1;
        scan.findings.push(Finding {
            source,
            classification: Classification::Unknown,
            priority: Priority::Low,
            reason: "PKCS#12 container not opened; inventory its contents manually".into(),
            detail: Detail::Container {
                format: "PKCS#12".into(),
            },
        });
        return;
    }

    let Ok(meta) = fs::metadata(path) else {
        scan.files_skipped += 1;
        return;
    };
    if meta.len() > MAX_FILE_BYTES {
        if is_crypto_extension(&ext) {
            scan.files_scanned += 1;
            scan.findings.push(Finding {
                source,
                classification: Classification::Unknown,
                priority: Priority::Low,
                reason: "file too large to scan safely; review manually".into(),
                detail: Detail::Unparsed {
                    note: "exceeds scan size limit".into(),
                },
            });
        } else {
            scan.files_skipped += 1;
        }
        return;
    }

    let Ok(bytes) = fs::read(path) else {
        scan.files_skipped += 1;
        return;
    };
    // Any file we read might contain key material; zeroize on drop.
    let bytes = Zeroizing::new(bytes);
    scan.files_scanned += 1;

    let pem_blocks = extract_pem_blocks(&bytes, include_private_keys);
    if !pem_blocks.is_empty() {
        for (label, der, pem_encrypted) in pem_blocks {
            if let Some(finding) = finding_for_pem_block(
                &source,
                &label,
                &der,
                pem_encrypted,
                include_private_keys,
                now_unix,
            ) {
                scan.findings.push(finding);
            }
        }
        return;
    }

    // No PEM: try DER, but only for plausible candidates (a DER
    // SEQUENCE within the size cap) to avoid parsing arbitrary data.
    if bytes.first() == Some(&0x30) {
        if let Ok(assessed) = cert::assess_certificate(&bytes, now_unix) {
            scan.findings.push(Finding {
                source,
                classification: assessed.classification,
                priority: assessed.priority,
                reason: assessed.reason,
                detail: Detail::Certificate(assessed.info),
            });
            return;
        }
        if include_private_keys {
            if let Some(key) = parse_private_key_outer(&bytes, None, false) {
                scan.findings.push(key_finding(source, key));
                return;
            }
        }
        if is_crypto_extension(&ext) {
            scan.findings.push(Finding {
                source,
                classification: Classification::Unknown,
                priority: Priority::Low,
                reason: "DER file with a cryptographic extension did not parse as a certificate or key; review manually".into(),
                detail: Detail::Unparsed {
                    note: "unrecognised DER structure".into(),
                },
            });
        }
    } else if include_private_keys {
        if let Some(key) = parse_openssh_key(&bytes) {
            scan.findings.push(key_finding(source, key));
        }
    }
}

fn is_crypto_extension(ext: &str) -> bool {
    matches!(
        ext,
        "pem" | "crt" | "cer" | "der" | "key" | "p12" | "pfx" | "pkcs12" | "p7b" | "p7c"
    )
}

/// PEM labels that carry private key material.
fn is_private_key_label(label: &str) -> bool {
    matches!(
        label,
        "PRIVATE KEY"
            | "ENCRYPTED PRIVATE KEY"
            | "RSA PRIVATE KEY"
            | "EC PRIVATE KEY"
            | "DSA PRIVATE KEY"
            | "OPENSSH PRIVATE KEY"
    )
}

/// Extract `(label, der, encrypted_header)` for every PEM block.
/// Traditional encrypted keys carry `Proc-Type: 4,ENCRYPTED` headers
/// before a blank line; only lines that are entirely base64 are
/// decoded, so headers never corrupt the payload. Malformed blocks
/// are skipped; a file with a PEM header but no decodable block
/// yields no blocks and falls through to DER handling.
///
/// Every intermediate that may hold key material — the lossy text
/// view of the file, the collected base64, the decoded DER — lives
/// in a [`Zeroizing`] buffer. When `include_private_keys` is false,
/// private-key blocks are skipped by label before any decoding, so
/// their material is never copied at all.
fn extract_pem_blocks(
    bytes: &[u8],
    include_private_keys: bool,
) -> Vec<(String, Zeroizing<Vec<u8>>, bool)> {
    // `from_utf8_lossy` may allocate an owned copy of the file
    // content; keep that copy zeroized like every other buffer that
    // may hold key material.
    let text = Zeroizing::new(String::from_utf8_lossy(bytes).into_owned());
    let mut blocks = Vec::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + "-----BEGIN ".len()..];
        let Some(label_end) = after.find("-----") else {
            break;
        };
        let label = after[..label_end].trim().to_string();
        let body_start = label_end + "-----".len();
        let end_marker = format!("-----END {label}-----");
        let Some(end) = after[body_start..].find(&end_marker) else {
            break;
        };
        let body = &after[body_start..body_start + end];
        if include_private_keys || !is_private_key_label(&label) {
            let encrypted_header = body.lines().any(|line| {
                let line = line.trim();
                line.starts_with("Proc-Type:") && line.contains("ENCRYPTED")
            });
            // The collected base64 is encoded key material for
            // private blocks; zeroize it on drop.
            let b64: Zeroizing<String> = Zeroizing::new(
                body.lines()
                    .map(str::trim)
                    .filter(|line| {
                        !line.is_empty()
                            && line
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                    })
                    .collect(),
            );
            if let Ok(der) = BASE64.decode(b64.as_bytes()) {
                blocks.push((label, Zeroizing::new(der), encrypted_header));
            }
        }
        rest = &after[body_start + end + end_marker.len()..];
    }
    blocks
}

fn finding_for_pem_block(
    source: &Source,
    label: &str,
    der: &[u8],
    pem_encrypted: bool,
    include_private_keys: bool,
    now_unix: i64,
) -> Option<Finding> {
    match label {
        "CERTIFICATE" => match cert::assess_certificate(der, now_unix) {
            Ok(assessed) => Some(Finding {
                source: source.clone(),
                classification: assessed.classification,
                priority: assessed.priority,
                reason: assessed.reason,
                detail: Detail::Certificate(assessed.info),
            }),
            Err(_) => Some(Finding {
                source: source.clone(),
                classification: Classification::Unknown,
                priority: Priority::Low,
                reason: "PEM certificate block did not parse; review manually".into(),
                detail: Detail::Unparsed {
                    note: "unparseable certificate".into(),
                },
            }),
        },
        "PRIVATE KEY"
        | "ENCRYPTED PRIVATE KEY"
        | "RSA PRIVATE KEY"
        | "EC PRIVATE KEY"
        | "DSA PRIVATE KEY" => {
            if !include_private_keys {
                return None;
            }
            match parse_private_key_outer(der, Some(label), pem_encrypted) {
                Some(key) => Some(key_finding(source.clone(), key)),
                None => Some(Finding {
                    source: source.clone(),
                    classification: Classification::Unknown,
                    priority: Priority::Low,
                    reason: "private key outer structure did not parse; review manually".into(),
                    detail: Detail::Unparsed {
                        note: "unparseable private key structure".into(),
                    },
                }),
            }
        }
        "OPENSSH PRIVATE KEY" => {
            if !include_private_keys {
                return None;
            }
            parse_openssh_key(der).map(|key| key_finding(source.clone(), key))
        }
        "PUBLIC KEY" => public_key_finding(source.clone(), der),
        "PKCS7" | "CMS" => Some(Finding {
            source: source.clone(),
            classification: Classification::Unknown,
            priority: Priority::Low,
            reason: "PKCS#7/CMS container not opened; inventory its contents manually".into(),
            detail: Detail::Container {
                format: "PKCS#7".into(),
            },
        }),
        // Certificate requests, CRLs and other PEM types are not
        // deployed cryptography; they are out of scope for v1.
        _ => None,
    }
}

fn public_key_finding(source: Source, der: &[u8]) -> Option<Finding> {
    let spki = x509_cert::SubjectPublicKeyInfo::from_der(der).ok()?;
    let oid = spki.algorithm.oid.to_string();
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.decode_as::<ObjectIdentifier>().ok())
        .map(|o| o.to_string());
    let (mut name, classification) = classify::public_key_algorithm(&oid, curve_oid.as_deref());
    if oid == classify::OID_RSA_ENCRYPTION || oid == classify::OID_RSA_PSS {
        if let Some(bits) =
            cert::rsa_bits_from_spki_bytes(spki.subject_public_key.as_bytes().unwrap_or(&[]))
        {
            name = format!("{name}-{bits}");
        }
    }
    let (priority, reason) = match classification {
        Classification::Classical => (
            Priority::Medium,
            format!("classical public key ({name}); plan migration"),
        ),
        Classification::Hybrid => (
            Priority::Info,
            format!("hybrid public key ({name}); no action"),
        ),
        Classification::PostQuantum => (
            Priority::Info,
            format!("post-quantum public key ({name}); no action"),
        ),
        Classification::Unknown => (
            Priority::Low,
            format!("unrecognised public key algorithm ({name}); review manually"),
        ),
    };
    Some(Finding {
        source,
        classification,
        priority,
        reason,
        detail: Detail::PublicKey {
            algorithm: name,
            algorithm_oid: oid,
        },
    })
}

/// A classified private key: metadata plus verdict.
pub(crate) struct AssessedKey {
    pub info: PrivateKeyInfo,
    pub classification: Classification,
}

fn key_finding(source: Source, key: AssessedKey) -> Finding {
    let encrypted_note = if key.info.encrypted {
        " (encrypted at rest)"
    } else {
        ""
    };
    let (priority, reason) = match key.classification {
        Classification::Classical => (
            Priority::Medium,
            format!(
                "classical private key ({}){encrypted_note}; migrate with its certificate",
                key.info.algorithm
            ),
        ),
        Classification::Hybrid => (
            Priority::Info,
            format!(
                "hybrid private key ({}){encrypted_note}; no action",
                key.info.algorithm
            ),
        ),
        Classification::PostQuantum => (
            Priority::Info,
            format!(
                "post-quantum private key ({}){encrypted_note}; no action",
                key.info.algorithm
            ),
        ),
        Classification::Unknown => (
            Priority::Low,
            format!(
                "private key algorithm not determined from outer structure{encrypted_note}; review manually"
            ),
        ),
    };
    Finding {
        source,
        classification: key.classification,
        priority,
        reason,
        detail: Detail::PrivateKey(key.info),
    }
}

// --- Private-key outer-structure parsing -----------------------------------
//
// Only the outer structure is navigated: sequence headers, the version
// integer and the algorithm identifier. Private components are skipped
// by length and never interpreted, copied or returned.

/// One DER TLV header: tag byte, header length, content length.
struct Tlv {
    tag: u8,
    header_len: usize,
    content_len: usize,
}

fn read_tlv(bytes: &[u8], offset: usize) -> Option<Tlv> {
    let tag = *bytes.get(offset)?;
    // Multi-byte tags do not occur in key outer structures.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (content_len, len_bytes) = cert::read_der_length(bytes.get(offset + 1..)?)?;
    let header_len = 1 + len_bytes;
    if offset + header_len + content_len > bytes.len() {
        return None;
    }
    Some(Tlv {
        tag,
        header_len,
        content_len,
    })
}

impl Tlv {
    fn content<'a>(&self, bytes: &'a [u8], offset: usize) -> &'a [u8] {
        &bytes[offset + self.header_len..offset + self.header_len + self.content_len]
    }
    fn total_len(&self) -> usize {
        self.header_len + self.content_len
    }
}

/// Decode an OID from its DER content bytes.
fn oid_from_content(content: &[u8]) -> Option<String> {
    // Rebuild a full TLV for the der crate.
    let mut tlv = Vec::with_capacity(content.len() + 2);
    tlv.push(0x06);
    if content.len() < 128 {
        tlv.push(u8::try_from(content.len()).ok()?);
    } else {
        return None;
    }
    tlv.extend_from_slice(content);
    let oid: ObjectIdentifier = ObjectIdentifier::from_der(&tlv).ok()?;
    Some(oid.to_string())
}

const OID_PBES2: &str = "1.2.840.113549.1.5.13";
const OID_PBES1_MD5_DES: &str = "1.2.840.113549.1.5.3";
const OID_PBES1_SHA1_DES: &str = "1.2.840.113549.1.5.10";
const OID_PBES1_SHA1_RC2: &str = "1.2.840.113549.1.5.11";
const OID_PBES1_SHA1_RC4: &str = "1.2.840.113549.1.5.6";

/// Classify a private key from its outer structure only.
///
/// `pem_label` is the PEM label when known; traditional formats
/// (PKCS#1/SEC1) declare their algorithm only there.
pub(crate) fn parse_private_key_outer(
    der: &[u8],
    pem_label: Option<&str>,
    pem_encrypted: bool,
) -> Option<AssessedKey> {
    match pem_label {
        Some("RSA PRIVATE KEY") => {
            // PKCS#1: algorithm known from the label. The structure
            // inside is private material and is not navigated at all.
            return Some(AssessedKey {
                info: PrivateKeyInfo {
                    format: "PKCS#1".into(),
                    algorithm: "RSA".into(),
                    algorithm_oid: Some(classify::OID_RSA_ENCRYPTION.into()),
                    encrypted: pem_encrypted,
                },
                classification: Classification::Classical,
            });
        }
        Some("DSA PRIVATE KEY") => {
            return Some(AssessedKey {
                info: PrivateKeyInfo {
                    format: "traditional DSA".into(),
                    algorithm: "DSA".into(),
                    algorithm_oid: Some(classify::OID_DSA.into()),
                    encrypted: pem_encrypted,
                },
                classification: Classification::Classical,
            });
        }
        Some("EC PRIVATE KEY") => {
            if pem_encrypted {
                // Traditionally encrypted: the body is ciphertext, so
                // there is no outer structure to read. Algorithm from
                // the label; curve unknown.
                return Some(AssessedKey {
                    info: PrivateKeyInfo {
                        format: "SEC1".into(),
                        algorithm: "ECDSA (curve not declared)".into(),
                        algorithm_oid: Some(classify::OID_EC_PUBLIC_KEY.into()),
                        encrypted: true,
                    },
                    classification: Classification::Classical,
                });
            }
            return parse_sec1_outer(der, pem_encrypted);
        }
        _ => {}
    }

    // PKCS#8 (plain or encrypted): SEQUENCE { ... }
    let outer = read_tlv(der, 0)?;
    if outer.tag != 0x30 {
        return None;
    }
    let body = outer.content(der, 0);
    let first = read_tlv(body, 0)?;
    match first.tag {
        // INTEGER version -> plain PKCS#8:
        // SEQUENCE { INTEGER, SEQUENCE { OID, params? }, OCTET STRING }
        0x02 => {
            let alg_offset = first.total_len();
            let alg_seq = read_tlv(body, alg_offset)?;
            if alg_seq.tag != 0x30 {
                return None;
            }
            let alg_body = alg_seq.content(body, alg_offset);
            let oid_tlv = read_tlv(alg_body, 0)?;
            if oid_tlv.tag != 0x06 {
                return None;
            }
            let oid = oid_from_content(oid_tlv.content(alg_body, 0))?;
            // Optional parameters: for EC keys this is the curve OID.
            let curve_oid = if oid == classify::OID_EC_PUBLIC_KEY {
                let params_offset = oid_tlv.total_len();
                read_tlv(alg_body, params_offset).and_then(|params| {
                    if params.tag == 0x06 {
                        oid_from_content(params.content(alg_body, params_offset))
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            let (name, classification) = classify::public_key_algorithm(&oid, curve_oid.as_deref());
            Some(AssessedKey {
                info: PrivateKeyInfo {
                    format: "PKCS#8".into(),
                    algorithm: name,
                    algorithm_oid: Some(oid),
                    encrypted: false,
                },
                classification,
            })
        }
        // SEQUENCE first -> encrypted PKCS#8:
        // SEQUENCE { SEQUENCE { OID PBES2, params }, OCTET STRING }
        0x30 => {
            let alg_body = first.content(body, 0);
            let oid_tlv = read_tlv(alg_body, 0)?;
            if oid_tlv.tag != 0x06 {
                return None;
            }
            let oid = oid_from_content(oid_tlv.content(alg_body, 0))?;
            if matches!(
                oid.as_str(),
                OID_PBES2
                    | OID_PBES1_MD5_DES
                    | OID_PBES1_SHA1_DES
                    | OID_PBES1_SHA1_RC2
                    | OID_PBES1_SHA1_RC4
            ) {
                Some(AssessedKey {
                    info: PrivateKeyInfo {
                        format: "encrypted PKCS#8".into(),
                        algorithm: "unknown (encrypted)".into(),
                        algorithm_oid: None,
                        encrypted: true,
                    },
                    classification: Classification::Unknown,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// SEC1 EC private key outer structure:
/// `SEQUENCE { INTEGER 1, OCTET STRING private, [0] curve OID?, ... }`.
/// The private octet string is skipped by length; its bytes are never
/// interpreted.
fn parse_sec1_outer(der: &[u8], pem_encrypted: bool) -> Option<AssessedKey> {
    let outer = read_tlv(der, 0)?;
    if outer.tag != 0x30 {
        return None;
    }
    let body = outer.content(der, 0);
    let version = read_tlv(body, 0)?;
    if version.tag != 0x02 {
        return None;
    }
    let private_offset = version.total_len();
    let private = read_tlv(body, private_offset)?;
    if private.tag != 0x04 {
        return None;
    }
    // Skip the private component by length only.
    let mut offset = private_offset + private.total_len();
    let mut curve_oid = None;
    while offset < body.len() {
        let Some(tlv) = read_tlv(body, offset) else {
            break;
        };
        if tlv.tag == 0xa0 {
            // [0] EXPLICIT parameters: contains the curve OID.
            let inner = tlv.content(body, offset);
            if let Some(oid_tlv) = read_tlv(inner, 0) {
                if oid_tlv.tag == 0x06 {
                    curve_oid = oid_from_content(oid_tlv.content(inner, 0));
                }
            }
            break;
        }
        offset += tlv.total_len();
    }
    let (name, classification) =
        classify::public_key_algorithm(classify::OID_EC_PUBLIC_KEY, curve_oid.as_deref());
    Some(AssessedKey {
        info: PrivateKeyInfo {
            format: "SEC1".into(),
            algorithm: name,
            algorithm_oid: Some(classify::OID_EC_PUBLIC_KEY.into()),
            encrypted: pem_encrypted,
        },
        classification,
    })
}

/// OpenSSH private key outer structure:
/// `openssh-key-v1\0`, then length-prefixed strings: cipher name, KDF
/// name, KDF options, key count, public key blob (whose first string
/// is the algorithm name). Parsing stops before the private section.
fn parse_openssh_key(bytes: &[u8]) -> Option<AssessedKey> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    let mut rest = bytes.strip_prefix(MAGIC)?;
    let cipher = read_ssh_string(&mut rest)?;
    let _kdf = read_ssh_string(&mut rest)?;
    let _kdf_options = read_ssh_string(&mut rest)?;
    if rest.len() < 4 {
        return None;
    }
    rest = &rest[4..]; // number of keys
    let public_blob = read_ssh_string(&mut rest)?;
    let mut blob_rest = public_blob;
    let algorithm = read_ssh_string(&mut blob_rest)?;
    let algorithm = std::str::from_utf8(algorithm).ok()?;

    let encrypted = cipher != b"none";
    let (name, classification) = match algorithm {
        "ssh-rsa" => ("RSA".to_string(), Classification::Classical),
        "ssh-dss" => ("DSA".to_string(), Classification::Classical),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => {
            ("Ed25519".to_string(), Classification::Classical)
        }
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => {
            ("ECDSA P-256".to_string(), Classification::Classical)
        }
        "ecdsa-sha2-nistp384" => ("ECDSA P-384".to_string(), Classification::Classical),
        "ecdsa-sha2-nistp521" => ("ECDSA P-521".to_string(), Classification::Classical),
        other => (
            format!("unknown algorithm {other}"),
            Classification::Unknown,
        ),
    };
    Some(AssessedKey {
        info: PrivateKeyInfo {
            format: "OpenSSH".into(),
            algorithm: name,
            algorithm_oid: None,
            encrypted,
        },
        classification,
    })
}

fn read_ssh_string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    if rest.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    if len > 64 * 1024 || rest.len() < 4 + len {
        return None;
    }
    let value = &rest[4..4 + len];
    *rest = &rest[4 + len..];
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIXED_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
        MAEC\n\
        -----END CERTIFICATE-----\n\
        -----BEGIN PRIVATE KEY-----\n\
        MAEC\n\
        -----END PRIVATE KEY-----\n\
        -----BEGIN OPENSSH PRIVATE KEY-----\n\
        MAEC\n\
        -----END OPENSSH PRIVATE KEY-----\n";

    #[test]
    fn extract_pem_blocks_includes_private_keys_when_asked() {
        let blocks = extract_pem_blocks(MIXED_PEM, true);
        let labels: Vec<&str> = blocks.iter().map(|(label, _, _)| label.as_str()).collect();
        assert_eq!(
            labels,
            ["CERTIFICATE", "PRIVATE KEY", "OPENSSH PRIVATE KEY"]
        );
    }

    #[test]
    fn extract_pem_blocks_skips_private_keys_without_decoding() {
        // With private keys excluded, private blocks are skipped by
        // label before any base64 decoding: only the certificate
        // block is extracted.
        let blocks = extract_pem_blocks(MIXED_PEM, false);
        let labels: Vec<&str> = blocks.iter().map(|(label, _, _)| label.as_str()).collect();
        assert_eq!(labels, ["CERTIFICATE"]);
    }
}
