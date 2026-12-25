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
use pyo3::types::{PyByteArray, PyBytes, PyString};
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

/// Python module definition.
#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(backend_info, m)?)?;
    m.add_class::<Vault>()?;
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
        let result: Result<(), &'static str> = (|| {
            let _password = extract_password_bytes(PasswordInput::Mutable(&mut input));
            Err("simulated downstream failure")
        })();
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
