//! Python bindings for NEXUS-Q.
//!
//! This crate exposes the library through PyO3. It is a thin
//! translation layer that delegates directly to `nexusq-core` and
//! marshals results and errors into Python objects. No
//! cryptography and no business logic live here.
//!
//! Secret input crosses only through the A4 extractor
//! (`extract_password`), per `docs/python/SECRET_CROSSING_CONTRACT.md`:
//! `str | bytes | bytearray` in, one minimized copy into a
//! `Zeroizing` Rust buffer, best-effort wipe of a caller-supplied
//! `bytearray`, sanitized errors. Immutable `str`/`bytes` originals
//! cannot be wiped by the binding, and no total zeroization or
//! single-physical-copy claim is made.

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyByteArray, PyBytes, PyString};
use zeroize::{Zeroize, Zeroizing};

/// Sanitized message for a password argument of the wrong type.
/// Never embeds the supplied value.
const INVALID_PASSWORD_TYPE: &str = "password must be str, bytes or bytearray";

/// Sanitized message for a `str` password that is not valid UTF-8
/// (lone surrogates). Never embeds the supplied value.
const INVALID_PASSWORD_ENCODING: &str = "password str must be encodable as UTF-8";

/// Explicit internal error categories for the public Python layer.
///
/// The category is the first exception argument and the sanitized
/// message is the second. The public package classifies errors by
/// category only, never by message text, so rewording a message
/// cannot change the public exception type or code. Categories
/// and messages never embed supplied values or core detail.
fn argument_error(category: &'static str, message: &'static str) -> PyErr {
    PyTypeError::new_err((category, message))
}

fn vault_error() -> PyErr {
    PyValueError::new_err(("vault_error", "vault operation failed"))
}

/// Password bytes borrowed from the caller, before extraction.
///
/// The mutable variant is the caller's `bytearray` buffer: it is
/// copied once and then overwritten with zeros, best-effort. The
/// immutable variant (`str`/`bytes`) cannot be wiped; that limit is
/// documented in the secret-crossing contract.
enum PasswordInput<'a> {
    Immutable(&'a [u8]),
    Mutable(&'a mut [u8]),
}

/// A4 extractor core: copy the password into a `Zeroizing` buffer
/// and wipe mutable input immediately after copying.
///
/// Intermediate copies are minimized, but this does not claim a
/// single physical copy end to end: the caller's original object
/// and CPython/core internals may hold copies outside this
/// function's control. The returned buffer is wiped on drop on
/// every path, including downstream validation or core failures,
/// because extraction (and the `bytearray` wipe) happen before
/// either runs.
fn extract_password_bytes(input: PasswordInput<'_>) -> Zeroizing<Vec<u8>> {
    match input {
        PasswordInput::Immutable(bytes) => Zeroizing::new(bytes.to_vec()),
        PasswordInput::Mutable(bytes) => {
            let copied = Zeroizing::new(bytes.to_vec());
            bytes.zeroize();
            copied
        }
    }
}

/// A4 extractor: accept `str | bytes | bytearray` and return the
/// password in a `Zeroizing` Rust buffer.
///
/// A caller-supplied `bytearray` is overwritten with zeros
/// best-effort immediately after copying. Original `str` and
/// `bytes` objects are immutable and cannot be wiped by the
/// binding; callers who need wipeable input must pass `bytearray`.
/// Errors are sanitized and never embed the supplied value.
fn extract_password(password: &Bound<'_, PyAny>) -> PyResult<Zeroizing<Vec<u8>>> {
    if let Ok(text) = password.cast::<PyString>() {
        let encoded = text
            .to_str()
            .map_err(|_| argument_error("invalid_password_encoding", INVALID_PASSWORD_ENCODING))?;
        return Ok(extract_password_bytes(PasswordInput::Immutable(
            encoded.as_bytes(),
        )));
    }
    if let Ok(bytes) = password.cast::<PyBytes>() {
        return Ok(extract_password_bytes(PasswordInput::Immutable(
            bytes.as_bytes(),
        )));
    }
    if let Ok(bytearray) = password.cast::<PyByteArray>() {
        // SAFETY: the GIL is held for the whole extraction and no
        // Python code runs while the buffer is borrowed — the copy
        // and the wipe complete before returning to the interpreter.
        // Concurrent mutation of a shared `bytearray` from another
        // thread during the call is caller error (see contract).
        let buffer = unsafe { bytearray.as_bytes_mut() };
        return Ok(extract_password_bytes(PasswordInput::Mutable(buffer)));
    }
    Err(argument_error(
        "invalid_password_type",
        INVALID_PASSWORD_TYPE,
    ))
}

/// Returns the library version.
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Returns build-time cryptographic backend metadata.
///
/// Contract (Phase 2.1): `backend` is the provider actually
/// compiled in, `build_variant` distinguishes the official wheel
/// configuration (`official`, RustCrypto) from an explicit native
/// opt-in source build (`native-opt-in`), and `backend_version`
/// is `None`: neither backend exposes an independent verifiable
/// component version distinct from the NEXUS-Q release version, so
/// none is invented or borrowed from `CARGO_PKG_VERSION`. No
/// paths, environment, flags or machine detail are exposed.
#[pyfunction]
fn backend_info(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let info = nexusq_core::backend_info();
    let build_variant = if info.native_available {
        "native-opt-in"
    } else {
        "official"
    };
    let result = pyo3::types::PyDict::new(py);
    result.set_item("backend", info.name)?;
    result.set_item("backend_version", py.None())?;
    result.set_item("build_variant", build_variant)?;
    Ok(result.into_any().unbind())
}

/// A vault file on disk.
///
/// Metadata handle only: no password, key material or unlocked
/// state is stored in this object.
#[pyclass]
struct Vault {
    path: String,
    format_version: u8,
}

#[pymethods]
impl Vault {
    /// Creates a new vault at `path` with the given password.
    ///
    /// `password` accepts `str | bytes | bytearray`. A
    /// `bytearray` is overwritten with zeros best-effort after the
    /// password is copied into zeroizing Rust memory; immutable
    /// `str`/`bytes` originals cannot be wiped by the binding. An
    /// optional `label` is stored in the vault metadata.
    #[staticmethod]
    #[pyo3(signature = (path, password, label=None))]
    fn create(
        path: &Bound<'_, PyAny>,
        password: &Bound<'_, PyAny>,
        label: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        // Extract (and wipe a `bytearray`) before validating the
        // remaining arguments or calling core, so defined failure
        // paths still leave mutable input wiped. The `Zeroizing`
        // buffer is wiped on drop on every exit path.
        let password = extract_password(password)?;
        let path = path
            .cast::<PyString>()
            .map_err(|_| argument_error("invalid_path_type", "path must be str"))?
            .to_str()
            .map_err(|_| {
                argument_error("invalid_path_encoding", "path must be encodable as UTF-8")
            })?;
        let label = match label {
            None => None,
            Some(label) if label.is_none() => None,
            Some(label) => Some(
                label
                    .cast::<PyString>()
                    .map_err(|_| argument_error("invalid_label_type", "label must be str or None"))?
                    .to_str()
                    .map_err(|_| {
                        argument_error("invalid_label_encoding", "label must be encodable as UTF-8")
                    })?
                    .to_owned(),
            ),
        };
        let vault = nexusq_core::vault::Vault::create(path, password.as_slice(), label)
            .map_err(|_| vault_error())?;
        Ok(Self {
            path: vault.path().display().to_string(),
            format_version: vault.header().version,
        })
    }

    /// Returns the path of the vault file.
    #[getter]
    fn path(&self) -> &str {
        &self.path
    }

    /// Returns the format version of the vault file.
    #[getter]
    fn format_version(&self) -> u8 {
        self.format_version
    }

    fn __repr__(&self) -> String {
        format!(
            "Vault(path={:?}, format_version={})",
            self.path, self.format_version
        )
    }
}

// ---- Phase 3.1 (#340): KEM opaque handles ----
use nexusq_core::crypto::aead::{self, Algorithm as AeadAlgorithm};
use nexusq_core::crypto::hash::sha256;
use nexusq_core::crypto::kdf::hkdf_sha256_len;
use nexusq_core::crypto::kem::{hybrid, ml_kem_512, ml_kem_768};
use nexusq_core::crypto::kem_1024;
use nexusq_core::crypto::random::OsRandomSource;

fn invalid_argument() -> PyErr {
    argument_error("invalid_argument", "invalid argument")
}
fn closed_error() -> PyErr {
    PyValueError::new_err(("closed", "handle is closed"))
}
fn kem_error() -> PyErr {
    PyValueError::new_err(("kem_error", "KEM operation failed"))
}
fn aead_error() -> PyErr {
    PyValueError::new_err(("aead_error", "AEAD operation failed"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KemAlg {
    MlKem512,
    MlKem768,
    XWing,
    Hybrid1024,
}
impl KemAlg {
    fn parse(s: &str) -> PyResult<Self> {
        match s {
            "ml-kem-512" => Ok(Self::MlKem512),
            "ml-kem-768" => Ok(Self::MlKem768),
            "x-wing" => Ok(Self::XWing),
            "hybrid-ml-kem-1024-x25519" => Ok(Self::Hybrid1024),
            _ => Err(invalid_argument()),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::MlKem512 => "ml-kem-512",
            Self::MlKem768 => "ml-kem-768",
            Self::XWing => "x-wing",
            Self::Hybrid1024 => "hybrid-ml-kem-1024-x25519",
        }
    }
    fn pk_len(self) -> usize {
        match self {
            Self::MlKem512 => ml_kem_512::PUBLIC_KEY_LEN,
            Self::MlKem768 => ml_kem_768::PUBLIC_KEY_LEN,
            Self::XWing => hybrid::PUBLIC_KEY_LEN,
            Self::Hybrid1024 => kem_1024::PUBLIC_KEY_LEN,
        }
    }
    fn ct_len(self) -> usize {
        match self {
            Self::MlKem512 => ml_kem_512::CIPHERTEXT_LEN,
            Self::MlKem768 => ml_kem_768::CIPHERTEXT_LEN,
            Self::XWing => hybrid::CIPHERTEXT_LEN,
            Self::Hybrid1024 => kem_1024::CIPHERTEXT_LEN,
        }
    }
}

fn exact_bytes<'a>(obj: &'a Bound<'_, PyAny>, min: usize, max: usize) -> PyResult<&'a [u8]> {
    let b = obj
        .cast::<PyBytes>()
        .map_err(|_| invalid_argument())?
        .as_bytes();
    if b.len() < min || b.len() > max {
        return Err(invalid_argument());
    }
    Ok(b)
}
fn alg_arg(obj: &Bound<'_, PyAny>) -> PyResult<KemAlg> {
    let s = obj
        .cast::<PyString>()
        .map_err(|_| invalid_argument())?
        .to_str()
        .map_err(|_| invalid_argument())?;
    KemAlg::parse(s)
}

/// Validate public-key structure as far as core does: exact length
/// plus the ML-KEM encapsulation-key parsing core performs. This
/// does not prove cryptographic validity beyond that parsing; the
/// X25519 component is length-checked only (low-order rejection, if
/// any, happens at encapsulation in core).
fn validate_pk(alg: KemAlg, pk: &[u8]) -> PyResult<()> {
    if pk.len() != alg.pk_len() {
        return Err(invalid_argument());
    }
    let ok = match alg {
        KemAlg::MlKem512 => ml_kem_512::validate_public_key(pk).is_ok(),
        KemAlg::MlKem768 => ml_kem_768::public_key_from_bytes(pk).is_ok(),
        KemAlg::XWing => {
            ml_kem_768::public_key_from_bytes(&pk[..ml_kem_768::PUBLIC_KEY_LEN]).is_ok()
        }
        KemAlg::Hybrid1024 => kem_1024::PreparedPublicKey::from_bytes(pk).is_ok(),
    };
    if ok { Ok(()) } else { Err(invalid_argument()) }
}

fn encapsulate_raw(alg: KemAlg, pk: &[u8]) -> PyResult<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    match alg {
        KemAlg::MlKem512 => ml_kem_512::encapsulate(pk).map_err(|_| kem_error()),
        KemAlg::MlKem768 => {
            let k = ml_kem_768::public_key_from_bytes(pk).map_err(|_| invalid_argument())?;
            Ok(ml_kem_768::encapsulate(&k))
        }
        KemAlg::XWing => hybrid::encapsulate(pk).map_err(|_| kem_error()),
        KemAlg::Hybrid1024 => kem_1024::encapsulate(pk).map_err(|_| kem_error()),
    }
}

enum KeyPairInner {
    MlKem512 {
        seed: Zeroizing<Vec<u8>>,
        pk: Vec<u8>,
    },
    MlKem768 {
        secret: ml_kem::DecapsulationKey768,
        pk: Vec<u8>,
    },
    XWing {
        pair: hybrid::KeyPair,
    },
    Hybrid1024 {
        pair: kem_1024::KeyPair,
    },
}
impl KeyPairInner {
    fn pk(&self) -> Vec<u8> {
        match self {
            Self::MlKem512 { pk, .. } | Self::MlKem768 { pk, .. } => pk.clone(),
            Self::XWing { pair } => pair.public_key_bytes(),
            Self::Hybrid1024 { pair } => pair.public_key_bytes(),
        }
    }
    fn decapsulate(&self, ct: &[u8]) -> PyResult<Zeroizing<[u8; 32]>> {
        match self {
            Self::MlKem512 { seed, .. } => {
                ml_kem_512::decapsulate(seed, ct).map_err(|_| kem_error())
            }
            Self::MlKem768 { secret, .. } => {
                ml_kem_768::decapsulate(secret, ct).map_err(|_| kem_error())
            }
            Self::XWing { pair } => hybrid::decapsulate(pair, ct).map_err(|_| kem_error()),
            Self::Hybrid1024 { pair } => kem_1024::decapsulate(pair, ct).map_err(|_| kem_error()),
        }
    }
}

#[pyclass(name = "_KemKeyPair")]
struct PyKemKeyPair {
    alg: KemAlg,
    inner: Option<KeyPairInner>,
}
#[pymethods]
impl PyKemKeyPair {
    #[staticmethod]
    fn generate(algorithm: &Bound<'_, PyAny>) -> PyResult<Self> {
        let alg = alg_arg(algorithm)?;
        let inner = match alg {
            KemAlg::MlKem512 => {
                let (seed, pk) = ml_kem_512::try_generate().map_err(|_| kem_error())?;
                KeyPairInner::MlKem512 { seed, pk }
            }
            KemAlg::MlKem768 => {
                let (secret, public) = ml_kem_768::try_generate().map_err(|_| kem_error())?;
                KeyPairInner::MlKem768 {
                    secret,
                    pk: ml_kem_768::public_key_bytes(&public),
                }
            }
            KemAlg::XWing => KeyPairInner::XWing {
                pair: hybrid::try_generate().map_err(|_| kem_error())?,
            },
            KemAlg::Hybrid1024 => KeyPairInner::Hybrid1024 {
                pair: kem_1024::try_generate().map_err(|_| kem_error())?,
            },
        };
        Ok(Self {
            alg,
            inner: Some(inner),
        })
    }
    #[getter]
    fn algorithm(&self) -> &'static str {
        self.alg.as_str()
    }
    #[getter]
    fn closed(&self) -> bool {
        self.inner.is_none()
    }
    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let inner = self.inner.as_ref().ok_or_else(closed_error)?;
        Ok(PyBytes::new(py, &inner.pk()))
    }
    fn decapsulate(&self, ciphertext: &Bound<'_, PyAny>) -> PyResult<PySharedSecret> {
        let inner = self.inner.as_ref().ok_or_else(closed_error)?;
        let ct = exact_bytes(ciphertext, self.alg.ct_len(), self.alg.ct_len())?;
        Ok(PySharedSecret {
            inner: Some(inner.decapsulate(ct)?),
        })
    }
    fn close(&mut self) {
        self.inner = None;
    }
    fn __repr__(&self) -> String {
        format!(
            "<KemKeyPair algorithm={} closed={}>",
            self.alg.as_str(),
            self.inner.is_none()
        )
    }
}

#[pyclass(name = "_KemPublicKey")]
struct PyKemPublicKey {
    alg: KemAlg,
    pk: Vec<u8>,
}
#[pymethods]
impl PyKemPublicKey {
    #[new]
    fn new(algorithm: &Bound<'_, PyAny>, public_key: &Bound<'_, PyAny>) -> PyResult<Self> {
        let alg = alg_arg(algorithm)?;
        let pk = exact_bytes(public_key, alg.pk_len(), alg.pk_len())?.to_vec();
        validate_pk(alg, &pk)?;
        Ok(Self { alg, pk })
    }
    #[getter]
    fn algorithm(&self) -> &'static str {
        self.alg.as_str()
    }
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.pk)
    }
    fn encapsulate<'py>(&self, py: Python<'py>) -> PyResult<(Bound<'py, PyBytes>, PySharedSecret)> {
        let (ct, ss) = encapsulate_raw(self.alg, &self.pk)?;
        Ok((PyBytes::new(py, &ct), PySharedSecret { inner: Some(ss) }))
    }
    fn fingerprint<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let mut data = Vec::new();
        data.extend_from_slice(b"NEXUS-Q/Python/kem-public-key-fingerprint/v1");
        data.extend_from_slice(&(self.alg.as_str().len() as u32).to_be_bytes());
        data.extend_from_slice(self.alg.as_str().as_bytes());
        data.extend_from_slice(&(self.pk.len() as u32).to_be_bytes());
        data.extend_from_slice(&self.pk);
        PyBytes::new(py, &sha256(&data))
    }
    fn __repr__(&self) -> String {
        format!("<KemPublicKey algorithm={}>", self.alg.as_str())
    }
}

#[pyclass(name = "_SharedSecret")]
struct PySharedSecret {
    inner: Option<Zeroizing<[u8; 32]>>,
}
#[pymethods]
impl PySharedSecret {
    #[getter]
    fn closed(&self) -> bool {
        self.inner.is_none()
    }
    #[pyo3(signature = (context, info=None, length=None))]
    fn derive_key(
        &self,
        context: &Bound<'_, PyAny>,
        info: Option<&Bound<'_, PyAny>>,
        length: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<PyDerivedKey> {
        let secret = self.inner.as_ref().ok_or_else(closed_error)?;
        let context = exact_bytes(context, 1, 1024)?;
        let info: &[u8] = match info {
            None => &[],
            Some(o) if o.is_none() => &[],
            Some(o) => exact_bytes(o, 0, 1024)?,
        };
        let length: usize = match length {
            None => 32,
            Some(o) if o.is_none() => 32,
            Some(o) if o.is_instance_of::<PyBool>() => return Err(invalid_argument()),
            Some(o) => o.extract().map_err(|_| invalid_argument())?,
        };
        if !(16..=64).contains(&length) {
            return Err(invalid_argument());
        }
        let mut salt_input = Vec::new();
        salt_input.extend_from_slice(b"NEXUS-Q/Python/derive-key/v1");
        salt_input.extend_from_slice(&(context.len() as u32).to_be_bytes());
        salt_input.extend_from_slice(context);
        let salt = sha256(&salt_input);
        let mut info_hkdf = Vec::new();
        info_hkdf.extend_from_slice(b"NEXUS-Q/Python/derived-key/v1");
        info_hkdf.extend_from_slice(&(info.len() as u32).to_be_bytes());
        info_hkdf.extend_from_slice(info);
        let derived = hkdf_sha256_len(secret.as_slice(), Some(&salt), &info_hkdf, length)
            .map_err(|_| kem_error())?;
        Ok(PyDerivedKey {
            inner: Some(derived),
        })
    }
    fn close(&mut self) {
        self.inner = None;
    }
    fn __repr__(&self) -> String {
        format!("<SharedSecret closed={}>", self.inner.is_none())
    }
}

fn aead_aad(aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"NEXUS-Q/Python/AEAD/v1");
    out.push(0x01);
    out.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    out.extend_from_slice(aad);
    out
}

#[pyclass(name = "_DerivedKey")]
struct PyDerivedKey {
    inner: Option<Zeroizing<Vec<u8>>>,
}
#[pymethods]
impl PyDerivedKey {
    #[getter]
    fn closed(&self) -> bool {
        self.inner.is_none()
    }
    #[getter]
    fn length(&self) -> PyResult<usize> {
        self.inner
            .as_ref()
            .map(|k| k.len())
            .ok_or_else(closed_error)
    }
    #[pyo3(signature = (plaintext, aad=None))]
    fn seal<'py>(
        &self,
        py: Python<'py>,
        plaintext: &Bound<'_, PyAny>,
        aad: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = self.inner.as_ref().ok_or_else(closed_error)?;
        if key.len() != 32 {
            return Err(invalid_argument());
        }
        let pt = exact_bytes(plaintext, 0, 16 * 1024 * 1024)?;
        let aad: &[u8] = match aad {
            None => &[],
            Some(o) if o.is_none() => &[],
            Some(o) => exact_bytes(o, 0, 8192)?,
        };
        let nonce = aead::random_nonce(&OsRandomSource::new()).map_err(|_| aead_error())?;
        let ct = aead::encrypt(
            AeadAlgorithm::ChaCha20Poly1305,
            key,
            &nonce,
            &aead_aad(aad),
            pt,
        )
        .map_err(|_| aead_error())?;
        let mut out = Vec::with_capacity(1 + 12 + ct.len());
        out.push(0x01);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(PyBytes::new(py, &out))
    }
    #[pyo3(signature = (sealed, aad=None))]
    fn open<'py>(
        &self,
        py: Python<'py>,
        sealed: &Bound<'_, PyAny>,
        aad: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = self.inner.as_ref().ok_or_else(closed_error)?;
        if key.len() != 32 {
            return Err(invalid_argument());
        }
        let sealed = exact_bytes(sealed, 0, 16 * 1024 * 1024 + 29)?;
        let aad: &[u8] = match aad {
            None => &[],
            Some(o) if o.is_none() => &[],
            Some(o) => exact_bytes(o, 0, 8192)?,
        };
        if sealed.len() < 1 + 12 + 16 || sealed[0] != 0x01 {
            return Err(aead_error());
        }
        let pt = aead::decrypt(
            AeadAlgorithm::ChaCha20Poly1305,
            key,
            &sealed[1..13],
            &aead_aad(aad),
            &sealed[13..],
        )
        .map_err(|_| aead_error())?;
        Ok(PyBytes::new(py, &pt))
    }
    fn close(&mut self) {
        self.inner = None;
    }
    fn __repr__(&self) -> String {
        match &self.inner {
            Some(k) => format!("<DerivedKey length={} closed=False>", k.len()),
            None => "<DerivedKey closed=True>".to_string(),
        }
    }
}

// Compile-time gate: decapsulation keys must zeroize on drop in the
// configuration nexusq-py is built with.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ml_kem::DecapsulationKey768>();
    assert_zeroize_on_drop::<ml_kem::DecapsulationKey1024>();
};

// ---- Phase 3.2 (#341): signature opaque handles ----
use nexusq_core::crypto::pq_sign::{
    self, ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN, MlDsa44KeyPair,
    MlDsa65KeyPair, MlDsa87KeyPair, PqSignError, SLH_DSA_SHAKE_128F_PUBLIC_KEY_LEN,
    SLH_DSA_SHAKE_128F_SIGNATURE_LEN, SlhDsaShake128fKeyPair,
};
use nexusq_core::crypto::sign;

fn signature_error() -> PyErr {
    PyValueError::new_err(("signature_error", "signature operation failed"))
}
fn signature_verification_error() -> PyErr {
    PyValueError::new_err((
        "signature_verification_failed",
        "signature verification failed",
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigAlg {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsaShake128f,
    Ed25519,
}
impl SigAlg {
    fn parse(s: &str) -> PyResult<Self> {
        match s {
            "ml-dsa-44" => Ok(Self::MlDsa44),
            "ml-dsa-65" => Ok(Self::MlDsa65),
            "ml-dsa-87" => Ok(Self::MlDsa87),
            "slh-dsa-shake-128f" => Ok(Self::SlhDsaShake128f),
            "ed25519" => Ok(Self::Ed25519),
            _ => Err(invalid_argument()),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
            Self::SlhDsaShake128f => "slh-dsa-shake-128f",
            Self::Ed25519 => "ed25519",
        }
    }
    fn pk_len(self) -> usize {
        match self {
            Self::MlDsa44 => ML_DSA_44_PUBLIC_KEY_LEN,
            Self::MlDsa65 => ML_DSA_65_PUBLIC_KEY_LEN,
            Self::MlDsa87 => ML_DSA_87_PUBLIC_KEY_LEN,
            Self::SlhDsaShake128f => SLH_DSA_SHAKE_128F_PUBLIC_KEY_LEN,
            Self::Ed25519 => sign::VERIFYING_KEY_LEN,
        }
    }
    fn sig_len(self) -> usize {
        match self {
            Self::MlDsa44 => ML_DSA_44_SIGNATURE_LEN,
            Self::MlDsa65 => ML_DSA_65_SIGNATURE_LEN,
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
            Self::SlhDsaShake128f => SLH_DSA_SHAKE_128F_SIGNATURE_LEN,
            Self::Ed25519 => sign::SIGNATURE_LEN,
        }
    }
}
fn sig_alg_arg(obj: &Bound<'_, PyAny>) -> PyResult<SigAlg> {
    let s = obj
        .cast::<PyString>()
        .map_err(|_| invalid_argument())?
        .to_str()
        .map_err(|_| invalid_argument())?;
    SigAlg::parse(s)
}

/// Validate a public key as far as core does per algorithm:
/// exact length for ML-DSA/SLH-DSA (their encodings decode any
/// correct-length bytes; that is not proof of cryptographic
/// validity, honest generation, or a matching private key), and
/// length plus curve-point decoding for Ed25519. ML-DSA-65 also
/// goes through the core verifier constructor, which decodes
/// (RustCrypto) or length-validates (native backend).
fn validate_sig_pk(alg: SigAlg, pk: &[u8]) -> PyResult<()> {
    if pk.len() != alg.pk_len() {
        return Err(invalid_argument());
    }
    let ok = match alg {
        SigAlg::MlDsa65 => pq_sign::MlDsa65VerifyingKey::from_public_key(pk).is_ok(),
        SigAlg::Ed25519 => sign::VerifyingKey::from_bytes(pk).is_ok(),
        _ => true,
    };
    if ok { Ok(()) } else { Err(invalid_argument()) }
}

fn map_pq_verify(result: Result<(), PqSignError>) -> PyResult<()> {
    match result {
        Ok(()) => Ok(()),
        Err(PqSignError::InvalidKey) => Err(invalid_argument()),
        Err(PqSignError::InvalidSignature | PqSignError::VerificationFailed) => {
            Err(signature_verification_error())
        }
        Err(_) => Err(signature_error()),
    }
}

fn verify_raw(alg: SigAlg, pk: &[u8], message: &[u8], signature: &[u8]) -> PyResult<()> {
    match alg {
        SigAlg::MlDsa44 => map_pq_verify(pq_sign::ml_dsa_44_verify(pk, message, signature)),
        SigAlg::MlDsa65 => map_pq_verify(pq_sign::ml_dsa_65_verify(pk, message, signature)),
        SigAlg::MlDsa87 => map_pq_verify(pq_sign::ml_dsa_87_verify(pk, message, signature)),
        SigAlg::SlhDsaShake128f => {
            map_pq_verify(pq_sign::slh_dsa_shake_128f_verify(pk, message, signature))
        }
        SigAlg::Ed25519 => {
            let vk = sign::VerifyingKey::from_bytes(pk).map_err(|_| invalid_argument())?;
            let sig = sign::Signature::from_bytes(signature).map_err(|_| invalid_argument())?;
            vk.verify(message, &sig)
                .map_err(|_| signature_verification_error())
        }
    }
}

enum SigningInner {
    MlDsa44(MlDsa44KeyPair),
    MlDsa65(MlDsa65KeyPair),
    MlDsa87(MlDsa87KeyPair),
    SlhDsaShake128f(SlhDsaShake128fKeyPair),
    Ed25519(Box<sign::KeyPair>),
}
impl SigningInner {
    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::MlDsa44(p) => p.public_key(),
            Self::MlDsa65(p) => p.public_key(),
            Self::MlDsa87(p) => p.public_key(),
            Self::SlhDsaShake128f(p) => p.public_key(),
            Self::Ed25519(p) => p.verifying.to_bytes().to_vec(),
        }
    }
    fn sign(&self, message: &[u8]) -> PyResult<Vec<u8>> {
        match self {
            Self::MlDsa44(p) => p.try_sign(message).map_err(|_| signature_error()),
            Self::MlDsa65(p) => p.try_sign(message).map_err(|_| signature_error()),
            Self::MlDsa87(p) => p.try_sign(message).map_err(|_| signature_error()),
            Self::SlhDsaShake128f(p) => p.try_sign(message).map_err(|_| signature_error()),
            Self::Ed25519(p) => Ok(p.signing.sign(message).to_bytes().to_vec()),
        }
    }
}

#[pyclass(name = "_SigningKeyPair")]
struct PySigningKeyPair {
    alg: SigAlg,
    inner: Option<SigningInner>,
}
#[pymethods]
impl PySigningKeyPair {
    #[staticmethod]
    fn generate(algorithm: &Bound<'_, PyAny>) -> PyResult<Self> {
        let alg = sig_alg_arg(algorithm)?;
        let inner = match alg {
            SigAlg::MlDsa44 => SigningInner::MlDsa44(
                MlDsa44KeyPair::try_generate().map_err(|_| signature_error())?,
            ),
            SigAlg::MlDsa65 => SigningInner::MlDsa65(
                MlDsa65KeyPair::try_generate().map_err(|_| signature_error())?,
            ),
            SigAlg::MlDsa87 => SigningInner::MlDsa87(
                MlDsa87KeyPair::try_generate().map_err(|_| signature_error())?,
            ),
            SigAlg::SlhDsaShake128f => SigningInner::SlhDsaShake128f(
                SlhDsaShake128fKeyPair::try_generate().map_err(|_| signature_error())?,
            ),
            SigAlg::Ed25519 => SigningInner::Ed25519(Box::new(
                sign::try_generate().map_err(|_| signature_error())?,
            )),
        };
        Ok(Self {
            alg,
            inner: Some(inner),
        })
    }
    #[getter]
    fn algorithm(&self) -> &'static str {
        self.alg.as_str()
    }
    #[getter]
    fn closed(&self) -> bool {
        self.inner.is_none()
    }
    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let inner = self.inner.as_ref().ok_or_else(closed_error)?;
        Ok(PyBytes::new(py, &inner.public_key()))
    }
    fn sign<'py>(
        &self,
        py: Python<'py>,
        message: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let inner = self.inner.as_ref().ok_or_else(closed_error)?;
        let message = exact_bytes(message, 0, 16 * 1024 * 1024)?;
        Ok(PyBytes::new(py, &inner.sign(message)?))
    }
    fn close(&mut self) {
        self.inner = None;
    }
    fn __repr__(&self) -> String {
        format!(
            "<SigningKeyPair algorithm={} closed={}>",
            self.alg.as_str(),
            self.inner.is_none()
        )
    }
}

#[pyclass(name = "_VerifyingKey")]
struct PyVerifyingKey {
    alg: SigAlg,
    pk: Vec<u8>,
}
#[pymethods]
impl PyVerifyingKey {
    #[new]
    fn new(algorithm: &Bound<'_, PyAny>, public_key: &Bound<'_, PyAny>) -> PyResult<Self> {
        let alg = sig_alg_arg(algorithm)?;
        let pk = exact_bytes(public_key, alg.pk_len(), alg.pk_len())?.to_vec();
        validate_sig_pk(alg, &pk)?;
        Ok(Self { alg, pk })
    }
    #[getter]
    fn algorithm(&self) -> &'static str {
        self.alg.as_str()
    }
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.pk)
    }
    fn verify(&self, message: &Bound<'_, PyAny>, signature: &Bound<'_, PyAny>) -> PyResult<()> {
        let message = exact_bytes(message, 0, 16 * 1024 * 1024)?;
        let signature = exact_bytes(signature, self.alg.sig_len(), self.alg.sig_len())?;
        verify_raw(self.alg, &self.pk, message, signature)
    }
    fn fingerprint<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let mut data = Vec::new();
        data.extend_from_slice(b"NEXUS-Q/Python/verifying-key-fingerprint/v1");
        data.extend_from_slice(&(self.alg.as_str().len() as u32).to_be_bytes());
        data.extend_from_slice(self.alg.as_str().as_bytes());
        data.extend_from_slice(&(self.pk.len() as u32).to_be_bytes());
        data.extend_from_slice(&self.pk);
        PyBytes::new(py, &sha256(&data))
    }
    fn __repr__(&self) -> String {
        format!("<VerifyingKey algorithm={}>", self.alg.as_str())
    }
}

/// Python module definition.
#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(backend_info, m)?)?;
    m.add_class::<Vault>()?;
    m.add_class::<PyKemKeyPair>()?;
    m.add_class::<PyKemPublicKey>()?;
    m.add_class::<PySharedSecret>()?;
    m.add_class::<PyDerivedKey>()?;
    m.add_class::<PySigningKeyPair>()?;
    m.add_class::<PyVerifyingKey>()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Distinctive canary: must never appear in errors or `repr`.
    /// These tests demonstrate non-exposure through those channels
    /// and wipe observation of mutable input; they are not proof
    /// of physical zeroization.
    const CANARY: &[u8] = b"canary-password-337-do-not-leak";

    #[test]
    fn mutable_input_is_copied_then_wiped() {
        let mut input = CANARY.to_vec();
        let extracted = extract_password_bytes(PasswordInput::Mutable(&mut input));
        assert_eq!(extracted.as_slice(), CANARY);
        assert!(input.iter().all(|byte| *byte == 0), "bytearray not wiped");
    }

    #[test]
    fn mutable_input_stays_wiped_on_downstream_failure() {
        // Extraction and wipe happen before downstream validation
        // or core calls, so a later failure cannot un-wipe input.
        let mut input = CANARY.to_vec();
        let result: Result<(), &'static str> = {
            let _password = extract_password_bytes(PasswordInput::Mutable(&mut input));
            Err("simulated downstream failure")
        };
        assert!(result.is_err());
        assert!(input.iter().all(|byte| *byte == 0), "bytearray not wiped");
    }

    #[test]
    fn immutable_input_is_copied_and_left_untouched() {
        // Documented limit: `str`/`bytes` originals cannot be
        // wiped by the binding. Assert the copy, not erasure.
        let input = CANARY.to_vec();
        let extracted = extract_password_bytes(PasswordInput::Immutable(&input));
        assert_eq!(extracted.as_slice(), CANARY);
        assert_eq!(input.as_slice(), CANARY);
    }

    #[test]
    fn empty_password_extracts_to_empty_buffer() {
        let mut input: Vec<u8> = Vec::new();
        let extracted = extract_password_bytes(PasswordInput::Mutable(&mut input));
        assert!(extracted.is_empty());
        assert!(input.is_empty());
    }

    #[test]
    fn sanitized_error_messages_never_contain_canary() {
        let canary = std::str::from_utf8(CANARY).unwrap();
        for message in [INVALID_PASSWORD_TYPE, INVALID_PASSWORD_ENCODING] {
            assert!(!message.contains(canary), "canary leaked in: {message}");
        }
    }

    #[test]
    fn vault_repr_never_contains_canary() {
        let vault = Vault {
            path: "/tmp/example.nqv".to_string(),
            format_version: 1,
        };
        let repr = vault.__repr__();
        let canary = std::str::from_utf8(CANARY).unwrap();
        assert!(!repr.contains(canary), "canary leaked in repr: {repr}");
        assert_eq!(repr, "Vault(path=\"/tmp/example.nqv\", format_version=1)");
    }
}
