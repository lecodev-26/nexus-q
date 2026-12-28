# #87-Python — FFI boundary checklist and inventory

Boundary inventory for the Python-specific scope of issue #87 (FFI/SDK
secret ownership), completed for the initial surface in Phase 1.3
(issue #337), updated in Phase 2.1 (issue #338) and extended with
the KEM handle surface in Phase 3.1 (issue #340). This document covers **only** the Python boundary
(`nexusq._native`, implemented in `crates/nexusq-py`). Completing it
does **not** close issue #87 globally and says nothing about the
other bindings, which remain in maintenance mode. It also does not
close issue #83; it records the state that later phases build on.

Contract references:

- [NEXUS-Q for Python — governance and API contract](README.md)
- [FFI secret-crossing contract](SECRET_CROSSING_CONTRACT.md) — the
  reusable rules every secret-bearing entry point must follow.

## How to read this inventory

Every symbol that crosses the boundary gets one entry with the same
ten fields:

1. **Symbol** — the Python-visible name and its Rust implementation.
2. **Types** — Python types in/out and the Rust types behind them.
3. **Secrets** — classification: public, secret input, secret handle,
   or plaintext product; what secret material is involved, if any.
4. **Copies** — copies the boundary itself makes, and copies it
   cannot rule out. No entry claims a single physical copy end to
   end unless that is actually provable, which for CPython inputs it
   is not.
5. **Ownership** — who owns each buffer/object and for how long.
6. **Errors** — what can fail and what the error may contain.
7. **Observable leaks** — `repr`, exceptions, logs, tracebacks or
   other channels where a value could become visible.
8. **Erasure** — what is wiped, best-effort or otherwise, and what
   explicitly cannot be wiped.
9. **Tests** — the non-exposure / behaviour tests that cover the
   entry, or the phase that will add them.
10. **Pending risks** — known gaps that remain open after this phase.

## Boundary rules (summary)

The full rules live in the
[secret-crossing contract](SECRET_CROSSING_CONTRACT.md). In short:

- [x] Single private boundary: every native call goes through
  `nexusq._native`; the public API exposes no PyO3 types.
- [x] No private key, seed, KEK, wrapped key material or raw shared
  secret crosses into Python — secret equals opaque Rust-owned
  handle, or it does not cross.
- [x] KEM shared secrets are handle-only in v1: no `to_bytes()` or
  equivalent raw export; derivation and AEAD happen in Rust.
- [x] Plaintext crosses only as a legitimate decrypt/open result,
  with the CPython zeroization caveat documented at the call site.
  (Phase 3.1: `DerivedKey.open()` is that surface.)
- [x] Passwords enter only through the A4 extractor: `str | bytes |
  bytearray`, minimized intermediate copies, `Zeroizing` Rust
  buffer, best-effort wipe of the caller's `bytearray`, never via
  argv, never logged. Immutable `str`/`bytes` originals cannot be
  wiped; see the contract.
- [x] Secret-bearing objects: redacted `repr`, no pickle/copy/
  deepcopy, no writable `__dict__`, idempotent `close()`/`lock()`,
  typed error on use after close; locking a vault invalidates
  derived handles. (Phase 3.1: `KemKeyPair`, `SharedSecret` and
  `DerivedKey` are the first secret-bearing objects; the `Vault`
  handle still holds no secret.)
- [x] Errors crossing the boundary are sanitized: stable messages,
  no secret material, no internal detail in server errors.
- [x] `Debug`/`repr`/logs/exceptions/tracebacks contain no secret
  canary, hex or base64 of secret material (issues #302, #83 scope).

## Per-PR requirements

Every pull request that adds or changes FFI surface must, in the same
PR:

- [ ] Add/update an inventory entry below for every symbol/value
  that crosses, with all ten fields.
- [ ] Add non-exposure tests (canary search over `repr`, exceptions
  and logs; no-pickle/copy; use-after-close) for new secret-bearing
  objects and entry points, including invalid-input and failure
  paths. Canaries prove non-exposure through those channels; they
  are not proof of physical zeroization.
- [ ] Add Rust↔Python interoperability tests for the area touched.
- [ ] Confirm no new claim contradicts the approved-claims list in
  the [API contract](README.md#security-limits-and-approved-claims).

## Boundary inventory (initial surface, Phase 1.3)

The current binding is the historical minimal surface: three module
members and one class with one constructor and two getters. No
unlock, key, decrypt, sign or export surface exists yet; adding any
of those requires a new inventory entry and the Phase 1 gate below.

### `nexusq.__version__` and `nexusq.version()`

1. **Symbol:** module attribute `__version__` and function
   `version()` in `crates/nexusq-py/src/lib.rs`.
2. **Types:** out `str` (Python) from `&'static str` (Rust,
   `CARGO_PKG_VERSION`).
3. **Secrets:** public. No secret material.
4. **Copies:** CPython creates a `str` object per access; contents
   are public.
5. **Ownership:** Rust owns the static string; Python owns the
   returned object.
6. **Errors:** none.
7. **Observable leaks:** none; the value is public by design.
8. **Erasure:** not applicable.
9. **Tests:** packaging gate in `sdk-ci.yml` (Phase 2.1) asserts
   metadata version, `__version__` and workspace version agree
   after PEP 440 normalization, on wheel and sdist installs.
10. **Pending risks:** future independent Python patches need
    their own version source and an explicit gate change; Cargo is
    the single source of truth until then.

### `nexusq.backend_info()`

1. **Symbol:** function `backend_info()` in
   `crates/nexusq-py/src/lib.rs`, delegating to
   `nexusq_core::backend_info()`, re-exported by the public
   package. Contract since Phase 2.1: `backend`,
   `backend_version`, `build_variant`.
2. **Types:** out `dict` with `backend: str`
   (`"rustcrypto"` official / `"native"` opt-in),
   `backend_version: str | None`, `build_variant: str`
   (`"official"` / `"native-opt-in"`).
3. **Secrets:** public build metadata. No secret material, paths,
   environment, flags or machine detail.
4. **Copies:** a fresh `dict` and `str` per call; contents public.
5. **Ownership:** Python owns the returned dict; no Rust state is
   retained.
6. **Errors:** dict construction can raise `MemoryError`; the
   message contains no secret material.
7. **Observable leaks:** none beyond the intended public metadata.
8. **Erasure:** not applicable.
9. **Tests:** packaging gate asserts the exact official values on
   the built wheel; a dedicated CI job builds the native opt-in
   wheel and asserts its identification. `backend_version` is
   `None` in both: neither backend exposes an independent
   verifiable component version distinct from the NEXUS-Q release
   version, so none is invented or borrowed.
10. **Pending risks:** if a backend later gains an independent
    version, `backend_version` must identify that component
    unambiguously and this entry must be updated in the same PR.

### Typed exceptions (`nexusq.NexusQError` and subclasses)

1. **Symbol:** `NexusQError`, `InvalidArgumentError`,
   `ClosedError`, `KemError`, `AeadError`, `VaultError`,
   `InternalError` in
   `crates/nexusq-py/python/nexusq/exceptions.py`, raised by the
   public package layer mapping native boundary errors. The
   middle three were added in Phase 3.1 (#340) for the KEM
   handle surface.
2. **Types:** Python exception classes with a stable `code: str`
   (`nexusq_error`, `invalid_argument`, `closed`, `kem_error`,
   `aead_error`, `vault_error`, `internal_error`) defined by
   each class and exposed as a read-only property; the
   constructor takes only the message, so a code cannot be
   supplied or overwritten by callers. Codes are independent of
   the message text.
3. **Secrets:** messages are sanitized; no password, buffer,
   internal path or Rust internal detail crosses in a message.
4. **Copies:** one exception object per failure; contents are the
   sanitized message and code only.
5. **Ownership:** Python owns the exception; no Rust state is
   retained and the native error is not chained (`from None`).
6. **Errors:** the native boundary raises explicit internal
   error categories (first exception argument, e.g.
   `invalid_password_type`, `vault_error`); the public package
   classifies by category only, never by message text, so
   rewording a native message cannot change the public type or
   code. Known argument categories map to
   `InvalidArgumentError` with fixed sanitized messages; the
   `vault_error` category maps to a generic
   `VaultError("vault operation failed")` and core detail does
   not cross; anything unrecognized maps to
   `InternalError("internal error")`. Phase 3.1 categories map
   the same way: `invalid_argument` to `InvalidArgumentError`,
   `closed` to `ClosedError("handle is closed")`, `kem_error`
   to `KemError("KEM operation failed")` and `aead_error` to
   `AeadError("AEAD operation failed")`, the last deliberately
   indistinguishable across wrong key/AAD, tampering, unknown
   envelope version and impossible length. Argument validation
   done in the public Python layer raises the same typed errors
   with fixed messages that never embed the offending value.
7. **Observable leaks:** type, code and sanitized message only;
   canary-tested including the vault directory path.
8. **Erasure:** not applicable; nothing secret is stored.
9. **Tests:** wheel smoke test asserts types, all codes,
   that codes cannot be set via the constructor or assigned,
   sanitized messages and canary absence on success-adjacent
   failure paths (core failure, validation failure, invalid
   types, lone surrogate), and that reworded native errors keep
   their category-based classification. Phase 3.1 KEM canaries
   (`crates/nexusq-py/ci/kem_canaries.py`, run in the wheel job)
   assert the same for `closed`/`kem_error`/`aead_error`/
   `invalid_argument`, including traceback rendering.
10. **Pending risks:** new operations must add only the
    subclasses they need, with codes registered here; do not
    predefine exceptions for future operations.

### `nexusq.Vault` (class)

1. **Symbol:** `#[pyclass] Vault` in `crates/nexusq-py/src/lib.rs`.
2. **Types:** opaque Python object wrapping Rust
   `Vault { path: String, format_version: u8 }`. It is a metadata
   handle only; the unlocked vault state never crosses.
3. **Secrets:** none held. No key material, KEK, wrapped material
   or password is stored in the object.
4. **Copies:** the path string is copied once at construction.
5. **Ownership:** Rust owns the fields; Python owns the object
   reference. Dropping the object drops the Rust struct.
6. **Errors:** construction errors are reported by `Vault.create`
   (below); the class itself has no other fallible operation.
7. **Observable leaks:** `repr` shows path and format version only
   (see `Vault.__repr__`).
8. **Erasure:** nothing secret to erase. The path string is freed
   on drop without wiping; it is not secret.
9. **Tests:** canary test asserts the password canary never appears
   in `repr` (Rust unit test plus wheel smoke test in
   `sdk-ci.yml`).
10. **Pending risks:** when Phase 4 adds session/unlock state, this
    entry must be revalidated: redacted `repr`, no pickle/copy,
    `close()`/`lock()` semantics and handle invalidation.

### `Vault.create(path, password, label=None)`

1. **Symbol:** `Vault.create` static method in
   `crates/nexusq-py/src/lib.rs`, delegating to
   `nexusq_core::vault::Vault::create`. This is currently the
   **only** password entry point on the Python boundary.
2. **Types:** in `path: str`, `password: str | bytes | bytearray`,
   `label: str | None`; out `Vault`. Rust side: `&str`,
   `Zeroizing<Vec<u8>>` for the password (A4 extractor), and
   `Option<String>` for the label.
3. **Secrets:** `password` is secret input. `path` and `label` are
   public metadata (the label is stored in the vault file).
4. **Copies:** the extractor copies the password bytes once into a
   `Zeroizing<Vec<u8>>` and passes a slice to core. Intermediate
   copies are minimized, but a single physical copy end to end is
   **not** claimed: the caller's original object, CPython internals
   and core KDF internals may hold copies outside the extractor's
   control.
5. **Ownership:** the caller owns the original password object; the
   extractor owns the `Zeroizing` buffer for the duration of the
   call and drops it (wiping it) on every exit path. Core borrows
   the slice and retains no password copy after return.
6. **Errors:** invalid password type, non-UTF-8 `str` (lone
   surrogates) and invalid `path`/`label` type raise
   `InvalidArgumentError` (`code="invalid_argument"`); core vault
   errors (already exists, I/O, KDF) raise a generic
   `VaultError` (`code="vault_error"`, message
   `"vault operation failed"`) so internal paths and Rust detail
   do not cross. Messages never embed the password value. The password
   argument is extracted — and a `bytearray` wiped — before
   `path`/`label` validation and before the core call, so defined
   failure paths after extraction still leave the `bytearray`
   wiped. Argument-count/keyword errors raised by PyO3 before the
   function body runs cannot wipe anything; that is documented in
   the contract.
7. **Observable leaks:** exceptions and tracebacks carry only the
   sanitized messages above; nothing is logged by the binding;
   `repr` of the returned object contains no password (see
   `Vault.__repr__`). The password is never accepted via argv —
   there is no CLI on this surface yet, and the contract forbids
   it when one lands.
8. **Erasure:** the Rust buffer is `Zeroizing` (wiped on drop,
   success and error paths alike). A caller-supplied `bytearray`
   is overwritten with zeros best-effort immediately after copying,
   including on the defined error paths above. Original `str` and
   `bytes` objects are immutable and **cannot** be wiped by the
   binding; callers who need wipeable input must pass `bytearray`.
   No total zeroization is promised: CPython, the allocator, swap
   and core internals are outside this guarantee.
9. **Tests:** Rust unit tests for the extractor core (mutable input
   wiped on success and on downstream failure, immutable input
   left untouched, error messages canary-free) and wheel smoke
   tests in `sdk-ci.yml` (create from `str`, `bytes` and
   `bytearray`; `bytearray` observed zeroed after success and
   after a core failure; invalid-type and invalid-`path` failures
   leave the `bytearray` zeroed and raise canary-free errors;
   `repr` canary-free). Canaries demonstrate non-exposure through
   errors/`repr`/validation, not physical zeroization.
10. **Pending risks:** core-side password handling (KDF inputs and
    intermediates) is issue #83 scope, tracked there, not
    re-audited here; `str`/`bytes` originals remain in caller
    memory until CPython frees them; free-threaded CPython
    concurrent mutation of a shared `bytearray` during extraction
    is out of scope (the extractor holds the GIL and calls no
    Python code while borrowing the buffer).

### `Vault.path` and `Vault.format_version` (getters)

1. **Symbol:** `path` and `format_version` getters on `Vault`.
2. **Types:** out `str` and `int` (`u8` in Rust).
3. **Secrets:** public metadata.
4. **Copies:** a fresh `str` per `path` access; contents public.
5. **Ownership:** Rust owns the stored values; Python owns the
   returned objects.
6. **Errors:** none.
7. **Observable leaks:** the vault path is visible by design.
8. **Erasure:** not applicable.
9. **Tests:** exercised by the wheel smoke test in `sdk-ci.yml`.
10. **Pending risks:** none known; future getters must be
    classified before exposure, especially anything derived from
    unlocked state.

### `Vault.__repr__`

1. **Symbol:** `__repr__` on `Vault`.
2. **Types:** out `str`: `Vault(path=..., format_version=...)`.
3. **Secrets:** public metadata only; never password or key
   material.
4. **Copies:** one formatted string per call.
5. **Ownership:** Python owns the returned string.
6. **Errors:** none.
7. **Observable leaks:** path and format version, by design.
8. **Erasure:** not applicable.
9. **Tests:** canary assertions in Rust unit tests and the wheel
   smoke test.
10. **Pending risks:** revalidate when the object gains session
    state in Phase 4.

## Boundary inventory (KEM handles, Phase 3.1, issue #340)

One entry per new public operation, naming both the public symbol
and the private native symbol behind it. The native classes are
`_KemKeyPair`, `_KemPublicKey`, `_SharedSecret` and `_DerivedKey`
in `nexusq._native`; they are not part of the public contract.
Algorithms: `ml-kem-512` (public key 800 B, ciphertext 768 B),
`ml-kem-768` (1184/1088), `x-wing` (1216/1120) and
`hybrid-ml-kem-1024-x25519` (1600/1600). The last is a NEXUS-Q
hybrid combiner, not X-Wing. Byte arguments must be exactly
`bytes` on both sides of the boundary (`str`, `bytearray`,
`memoryview` and `bytes` subclasses are rejected with sanitized
errors that never embed the value), and lengths are validated in
Python and again in Rust before the core is called. The GIL is
not released; handles are not guaranteed safe for `close()`
racing an operation on another thread.

### `KemAlgorithm`

1. **Symbol:** `KemAlgorithm(StrEnum)` in
   `crates/nexusq-py/python/nexusq/__init__.py`; members
   `ML_KEM_512`, `ML_KEM_768`, `X_WING`,
   `HYBRID_ML_KEM_1024_X25519`. The native side receives only
   the member's string value.
2. **Types:** `StrEnum` with values `ml-kem-512`, `ml-kem-768`,
   `x-wing`, `hybrid-ml-kem-1024-x25519`; Rust parses the value
   into its algorithm enum.
3. **Secrets:** public. No secret material.
4. **Copies:** enum members are singletons; the value string is
   public.
5. **Ownership:** Python owns the enum; no Rust state retained.
6. **Errors:** anything that is not exactly a `KemAlgorithm`
   member — including a plain `str` equal to a member value —
   raises `InvalidArgumentError` before any native call; an
   unknown value reaching Rust is `invalid_argument` likewise.
7. **Observable leaks:** algorithm names only, by design.
8. **Erasure:** not applicable.
9. **Tests:** KEM canaries assert exact values, X-Wing/hybrid
   distinctness and strict-member rejection on `generate()` and
   `KemPublicKey`.
10. **Pending risks:** adding an algorithm is a new inventory
    and canary obligation, not a silent enum extension.

### `KemKeyPair.generate(algorithm)` / `_KemKeyPair.generate(alg)`

1. **Symbol:** classmethod `KemKeyPair.generate` delegating to
   `_native._KemKeyPair.generate(alg_str)`, which generates the
   key pair in the Rust core.
2. **Types:** in `KemAlgorithm` (native: algorithm `str`); out
   `KemKeyPair` wrapping `_KemKeyPair` with `.algorithm: str`,
   `.public_key: bytes`, `.decapsulate()`, `.close()`,
   `.closed`.
3. **Secrets:** secret handle. The seed/private key is generated
   and held only in Rust (zeroizing types per algorithm); it
   never crosses. The public key is public.
4. **Copies:** the public key bytes are copied once into the
   Python wrapper at generation; private material has no
   Python-side copy. No single-physical-copy claim is made for
   Rust-internal generation intermediates.
5. **Ownership:** Rust owns the private material inside the
   native handle until `close()` or drop; Python owns the
   wrapper and its public-key copy.
6. **Errors:** non-member algorithm raises
   `InvalidArgumentError`; core generation failure maps from
   `kem_error` to `KemError("KEM operation failed")`; a native
   result whose algorithm or public-key length does not match
   the request is `InternalError`. No detail or material in
   messages.
7. **Observable leaks:** `repr` shows algorithm and `closed`
   only; the public key is available by design via
   `public_key`. Nothing is logged.
8. **Erasure:** `close()`/drop drops the Rust private material
   (zeroized according to the holding Rust types; no total
   zeroization claim). With the native-backend opt-in, extra
   hybrid key fields are outside Rust `ZeroizeOnDrop`;
   official wheels do not use that backend.
9. **Tests:** KEM canaries (all four algorithms: sizes, repr,
   immutability, no secret-export attributes) and Rust↔Python
   interop in both directions; Rust-side vectors remain in core.
10. **Pending risks:** no seed/private-key import or export and
    no persistence in this phase (Phase 4); concurrent
    `close()` is not guaranteed safe (see section intro).

### `KemKeyPair.algorithm` / `KemKeyPair.public_key` (native getters)

1. **Symbol:** properties `algorithm` and `public_key` on
   `KemKeyPair`, backed by `_KemKeyPair.algorithm` /
   `_KemKeyPair.public_key` read once at generation.
2. **Types:** out `KemAlgorithm` and `bytes` of the exact
   algorithm length.
3. **Secrets:** public metadata and public key only.
4. **Copies:** `public_key` returns a fresh `bytes` copy on
   every access, never a shared or mutable view.
5. **Ownership:** Python wrapper owns the stored public copy;
   the caller owns each returned copy.
6. **Errors:** `algorithm` remains readable after `close()`;
   `public_key` raises `ClosedError` after `close()`, like
   every other operation on the handle (copy it out first if
   needed afterwards).
7. **Observable leaks:** the public key, by design.
8. **Erasure:** not applicable; public material is not wiped.
9. **Tests:** KEM canaries assert exact lengths, copy freshness
   (`is not` between accesses) and `ClosedError` after close.
10. **Pending risks:** none known; future getters must be
    classified before exposure.

### `KemKeyPair.decapsulate(ciphertext)` / `_KemKeyPair.decapsulate(ct)`

1. **Symbol:** `KemKeyPair.decapsulate` delegating to
   `_KemKeyPair.decapsulate(ct)`, returning `_SharedSecret`
   wrapped as `SharedSecret`.
2. **Types:** in exact `bytes` ciphertext of the exact
   algorithm length; out `SharedSecret` handle. No secret bytes
   cross in either direction.
3. **Secrets:** secret handle out; ciphertext is public input.
   The shared secret exists only inside the Rust handle.
4. **Copies:** ciphertext bytes are borrowed/copied into Rust
   for the call; the caller's `bytes` is immutable and cannot
   be wiped, and is public anyway.
5. **Ownership:** Rust owns the shared secret in the new
   handle; the key pair keeps owning its private material
   (decapsulation does not consume it).
6. **Errors:** wrong type/length raises
   `InvalidArgumentError`; use after close raises
   `ClosedError`; core failure maps `kem_error` to `KemError`.
   Implicit rejection is algorithm-specific and not
   generalized: for ML-KEM-512/768 an altered ciphertext of
   valid length does not raise and yields a different secret
   (surfacing at later AEAD `open()`); the hybrids' X25519
   component may reject some altered inputs. Successful
   decapsulation is never sender authentication.
7. **Observable leaks:** typed errors with fixed messages only;
   the resulting handle's `repr` is redacted.
8. **Erasure:** closing the returned handle drops/zeroizes the
   Rust shared secret per its type; intermediates are
   zeroizing in Rust.
9. **Tests:** KEM canaries (roundtrip via derive+seal for all
   algorithms, altered-ciphertext behaviour per above, foreign
   key pair cannot open, invalid type/length, use after close)
   and interop both directions.
10. **Pending risks:** no raw-secret export exists to misuse;
    protocols needing one must add a core operation instead of
    opening the boundary.

### `KemPublicKey(algorithm, public_key)` / `_KemPublicKey(alg, pk)`, `.algorithm`, `.to_bytes()`

1. **Symbol:** `KemPublicKey.__init__` delegating to
   `_native._KemPublicKey(alg_str, pk_bytes)`; properties/
   methods `algorithm` and `to_bytes()` backed by the native
   `.algorithm` / `.to_bytes()`.
2. **Types:** in `KemAlgorithm` and exact `bytes` of the exact
   algorithm length; out immutable `KemPublicKey`, `KemAlgorithm`
   and fresh `bytes` copies respectively.
3. **Secrets:** public key only; no secret material is accepted
   or stored.
4. **Copies:** the encoding is copied into Rust at construction
   and copied back out fresh on every `to_bytes()`.
5. **Ownership:** Rust handle and Python wrapper each hold the
   public encoding; callers own returned copies.
6. **Errors:** non-member algorithm, non-`bytes` or wrong
   length raises `InvalidArgumentError` in Python; a native
   `invalid_argument` (structural checks in the core) maps to
   the same type with a fixed message. Acceptance validates
   length and core structural checks only; it does not assert
   cryptographic validity, honest generation, existence of a
   matching private key, or holder identity.
7. **Observable leaks:** algorithm in `repr`; the encoding via
   `to_bytes()`, by design.
8. **Erasure:** not applicable; public material. The object has
   no `close()` and, for uniformity with secret handles, cannot
   be copied or pickled; reconstruct from `to_bytes()`.
9. **Tests:** KEM canaries (exact length/type rejection,
   cross-algorithm length mismatch, copy freshness, identity
   equality, immutability, no `decapsulate`/`close`).
10. **Pending risks:** callers must not treat construction
    success as key validation or authentication (documented in
    the API contract and docstring).

### `KemPublicKey.encapsulate()` / `_KemPublicKey.encapsulate()`

1. **Symbol:** `KemPublicKey.encapsulate` delegating to
   `_KemPublicKey.encapsulate()`, returning
   `(ciphertext: bytes, SharedSecret)`.
2. **Types:** no input; out exact-length ciphertext `bytes`
   (public) and a `SharedSecret` handle wrapping
   `_SharedSecret`.
3. **Secrets:** secret handle out; ciphertext public. The
   shared secret never crosses as bytes.
4. **Copies:** ciphertext copied once into a fresh Python
   `bytes`; no Python copy of the secret exists.
5. **Ownership:** Rust owns the shared secret in the new
   handle; Python owns the ciphertext copy.
6. **Errors:** core failure maps `kem_error` to `KemError`
   with a fixed message; malformed native results (type,
   tuple shape, ciphertext length) are `InternalError`.
7. **Observable leaks:** ciphertext by design; redacted handle
   `repr`; nothing logged.
8. **Erasure:** closing the returned handle drops/zeroizes the
   Rust shared secret per its type.
9. **Tests:** KEM canaries (sizes, cross-open equality with
   decapsulation, distinct secrets do not open each other's
   sealed values) and interop both directions, where equality
   is proven by AEAD cross-open, never raw comparison.
10. **Pending risks:** encapsulation to an untrusted public key
    authenticates nobody; see the `KemPublicKey` entry.

### `KemPublicKey.fingerprint()` / `_KemPublicKey.fingerprint()`

1. **Symbol:** `KemPublicKey.fingerprint` delegating to
   `_KemPublicKey.fingerprint()`, computed in Rust as
   SHA-256 over a fixed domain prefix, the length-prefixed
   algorithm value and the length-prefixed public key.
2. **Types:** no input; out 32-byte `bytes`.
3. **Secrets:** public. Computed only over public material;
   never over a secret, shared secret or derived key.
4. **Copies:** a fresh `bytes` per call.
5. **Ownership:** Python owns each returned copy; no Rust state
   retained.
6. **Errors:** none expected; a non-32-byte native result is
   `InternalError`.
7. **Observable leaks:** the fingerprint itself, by design. It
   identifies exact public bytes for comparison; it is not a
   guarantee of identity or authentication.
8. **Erasure:** not applicable.
9. **Tests:** KEM canaries assert stability, 32-byte length,
   copy freshness, and distinctness across keys and algorithms.
10. **Pending risks:** do not promote the fingerprint into an
    identity/authentication claim without a new review.

### `SharedSecret.derive_key(context, info, length)` / `_SharedSecret.derive_key(...)`

1. **Symbol:** `SharedSecret.derive_key` delegating to
   `_SharedSecret.derive_key(context, info, length)`, HKDF-SHA256
   in Rust, returning `_DerivedKey` wrapped as `DerivedKey`.
   Salt and info inputs are domain-separated with fixed
   prefixes and length-prefixed `context`/`info` (no ambiguous
   concatenation).
2. **Types:** in exact `bytes` `context` (1..1024), exact
   `bytes` `info` (0..1024, default empty) and `int` `length`
   (16..64, default 32; `bool` rejected); out `DerivedKey`
   handle. `SharedSecret` has no `seal`/`open`/`to_bytes`.
3. **Secrets:** secret handle in and out; `context`/`info` are
   separation inputs, not key material, but are still never
   echoed in errors. Derived material never crosses as bytes.
4. **Copies:** `context`/`info` are copied into Rust for the
   call; HKDF intermediates are zeroizing in Rust. The
   caller's immutable `bytes` cannot be wiped.
5. **Ownership:** Rust owns both handles' material; derivation
   does not consume the shared secret.
6. **Errors:** invalid type/length raises
   `InvalidArgumentError`; use after close raises
   `ClosedError`; a native length mismatch is `InternalError`.
7. **Observable leaks:** fixed sanitized messages; redacted
   `repr` on both handles (derived length and `closed` only).
8. **Erasure:** closing either handle drops its Rust material
   independently; closing the shared secret does not invalidate
   already-derived keys.
9. **Tests:** KEM canaries (boundary sizes, invalid
   context/info/length, context/info separation proven by AEAD
   failure, lengths 16..64) and interop with the fixed
   interop context.
10. **Pending risks:** `context` discipline is the caller's
    protocol responsibility; reuse across purposes weakens
    separation and is documented as such.

### `DerivedKey.seal(plaintext, aad)` / `_DerivedKey.seal(pt, aad)`

1. **Symbol:** `DerivedKey.seal` delegating to
   `_DerivedKey.seal(pt, aad)`, ChaCha20-Poly1305 in Rust with
   a random 12-byte nonce generated in Rust and an internal
   domain-separated, length-prefixed AAD construction.
2. **Types:** in exact `bytes` plaintext (0..16 MiB) and exact
   `bytes` `aad` (0..8192, default empty); only on a 32-byte
   derived key. Out `bytes` envelope
   `0x01 || nonce[12] || ciphertext || tag[16]`.
3. **Secrets:** plaintext is secret input; the key never
   crosses; the sealed output is public ciphertext. The Python
   AEAD v1 envelope is not a universal format and not a
   substitute for Sealed v1.
4. **Copies:** plaintext is copied into Rust for the call; the
   caller's immutable `bytes` cannot be wiped by the binding.
   No single-physical-copy claim for CPython-side plaintext.
5. **Ownership:** Rust owns the key; Python owns the plaintext
   original and the sealed result.
6. **Errors:** non-32-byte key, invalid type or over-limit
   input raises `InvalidArgumentError`; use after close raises
   `ClosedError`; core failure maps `aead_error` to the generic
   `AeadError`. Messages never embed plaintext or AAD.
7. **Observable leaks:** sealed length reveals plaintext length
   plus 29 bytes (inherent to the envelope); errors and `repr`
   carry no material; nothing is logged.
8. **Erasure:** Rust-side plaintext/intermediate buffers are
   zeroizing; Python-side plaintext originals are outside the
   wiping perimeter (documented caveat, no total-zeroization
   claim).
9. **Tests:** KEM canaries (format byte, exact overhead,
   nonce randomness, empty plaintext, boundary AAD, over-limit
   rejection, canary absence from sealed/errors/tracebacks) and
   interop sealing in both directions.
10. **Pending risks:** none known beyond the plaintext
    lifetime caveat above.

### `DerivedKey.open(sealed, aad)` / `_DerivedKey.open(sealed, aad)`

1. **Symbol:** `DerivedKey.open` delegating to
   `_DerivedKey.open(sealed, aad)`, ChaCha20-Poly1305 in Rust.
2. **Types:** in exact `bytes` sealed value (at most 16 MiB
   plus the 29-byte envelope overhead)
   and exact `bytes` `aad` (0..8192); only on a 32-byte
   derived key. Out plaintext `bytes`.
3. **Secrets:** plaintext product out — the one legitimate
   plaintext crossing; the key never crosses.
4. **Copies:** sealed/AAD copied into Rust for the call;
   plaintext copied once into the returned Python `bytes`.
5. **Ownership:** Rust owns the key; Python owns the returned
   plaintext and is responsible for its lifetime.
6. **Errors:** non-32-byte key, invalid type or over-limit
   input raises `InvalidArgumentError`; use after close raises
   `ClosedError`; wrong key/AAD, tampering (version, nonce,
   ciphertext or tag), unknown envelope version and impossible
   length all map `aead_error` to the same generic
   `AeadError("AEAD operation failed")`.
7. **Observable leaks:** the plaintext result by design;
   failure modes are indistinguishable; errors/`repr` carry no
   material.
8. **Erasure:** Rust-side buffers are zeroizing; the returned
   Python plaintext leaves the wiping perimeter and CPython
   does not guarantee its zeroization (documented at the call
   site).
9. **Tests:** KEM canaries (roundtrip, tamper matrix with a
   single indistinguishable message, wrong key/context/info/
   AAD, truncation) and interop opening in both directions.
10. **Pending risks:** callers holding plaintext longer than
    needed is outside the binding's control.

### Handle lifecycle: `close()` / `closed` / context managers / `repr` / identity

1. **Symbol:** `close()`, `closed`, `__enter__`/`__exit__` and
   `__repr__` on `KemKeyPair`, `SharedSecret` and `DerivedKey`,
   delegating to the native `.close()` / `.closed`;
   `DerivedKey.length` backed by `_DerivedKey.length`;
   immutability, identity equality/hashing and copy/pickle
   rejection on all four handle classes including
   `KemPublicKey`.
2. **Types:** `close()` returns `None`; `closed` is `bool`;
   `length` is `int`; `repr` formats are
   `<KemKeyPair algorithm=... closed=...>`,
   `<KemPublicKey algorithm=...>`, `<SharedSecret closed=...>`
   and `<DerivedKey length=... closed=...>`.
3. **Secrets:** secret handles hold material only in Rust;
   `repr`/`str` expose algorithm, length and closed state only,
   never material, hex or base64 of material.
4. **Copies:** no copy path exists: `copy.copy`,
   `copy.deepcopy`, `pickle`, `__reduce__`, `__reduce_ex__`
   and `__getstate__` raise `TypeError` with a fixed message;
   there is no `__dict__`, slots cannot be reassigned or
   deleted (the native reference cannot be substituted), and
   direct construction of secret handles raises the same fixed
   `TypeError`. Weak references are allowed (no material
   export).
5. **Ownership:** each wrapper owns its native handle reference
   exclusively; identity is the only equality, so two handles
   over equal public bytes are distinct objects.
6. **Errors:** double `close()` is a no-op; entering a closed
   handle and secret operations after close raise
   `ClosedError`; the context manager closes on exit including
   when the block raises, and never suppresses the exception.
7. **Observable leaks:** closed state, algorithm and derived
   length only.
8. **Erasure:** `close()` takes and drops the Rust material
   (zeroized per the holding types, native-backend opt-in
   caveat in the `generate` entry); dropping the wrapper
   without closing drops the native handle the same way. No
   total-zeroization claim for CPython, allocator or swap.
9. **Tests:** KEM canaries assert all of the above per handle
   type, including canary/hex/base64 absence from `repr`/`str`
   and algorithm/`closed` survival after close. Canaries prove
   non-exposure through these channels, not physical
   zeroization.
10. **Pending risks:** concurrent `close()` racing an operation
    on another thread is not guaranteed safe (GIL not released,
    documented); free-threaded CPython needs a fresh review.

### Interop helper (test-only, not shipped)

1. **Symbol:** Rust example `kem_interop` (modes `fixture-pk`,
   `open-sealed`, `encapsulate-to`, args algorithm and
   directory) driven by `crates/nexusq-py/ci/kem_interop.py`
   in the `kem-interop` CI job. It is not part of the public
   API, not in the wheel, and adds no `_native` symbols.
2. **Types:** files `pk.bin`, `ct.bin`, `sealed.bin` in a
   temporary directory; fixed context `interop-context`, AAD
   `interop-aad`, plaintext `interop-plaintext`.
3. **Secrets:** only public keys, ciphertexts and sealed values
   cross through files. The fixture seed exists only in Rust
   test data; no seed, private key, shared secret or derived
   key is written to disk, passed in argv or printed. Equality
   is proven by AEAD cross-open in both directions for all
   four algorithms, never by raw-secret comparison.
4. **Copies:** one file copy of each public/sealed value per
   direction.
5. **Ownership:** the Python script owns the temporary
   directory and deletes it on every exit path, including
   failure.
6. **Errors:** helper failure is reported with mode, algorithm
   and exit code only; helper output is never echoed into CI
   logs.
7. **Observable leaks:** none beyond public/sealed test values
   in a deleted temporary directory.
8. **Erasure:** temporary files are removed with the directory;
   no secret was ever in them.
9. **Tests:** the `kem-interop` job itself, on the installed
   wheel plus the built example.
10. **Pending risks:** the fixture seed must stay test-only; if
    the helper ever gains a mode that writes anything else, this
    entry must be re-reviewed first.

## Boundary inventory (signature handles, Phase 3.2, issue #341)

Native classes `_SigningKeyPair` and `_VerifyingKey` in
`nexusq._native`; not public contract. Algorithms and exact
sizes: `ml-dsa-44` (public key 1312 B, signature 2420 B),
`ml-dsa-65` (1952/3309), `ml-dsa-87` (2592/4627),
`slh-dsa-shake-128f` (32/17088), `ed25519` (32/64). Signing
context is empty (`ctx = b""`) and not exposed. RustCrypto
routes sign deterministically; native-backend ML-DSA-65 is
hedged, so signatures need not be byte-identical across
backends, only verifiable. Byte arguments are exactly `bytes`;
message at most 16 MiB; lengths validated in Python and Rust.
GIL is not released; `close()` racing an operation is not
guaranteed safe. Official-vector coverage: NIST ACVP ML-DSA
subset in `crates/nexusq-ml-dsa/tests/acvp/` covers ML-DSA-65
only (not FIPS validation); ML-DSA-44/87, SLH-DSA and Ed25519
have core roundtrip/tamper tests and Rust↔Python interop here,
which are not labelled official vectors.

### `SignatureAlgorithm`

1. **Symbol:** `SignatureAlgorithm(StrEnum)`; native receives
   only the member value string.
2. **Types:** values `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`,
   `slh-dsa-shake-128f`, `ed25519`.
3. **Secrets:** public.
4. **Copies:** singletons; value string public.
5. **Ownership:** Python; no Rust state.
6. **Errors:** non-member, including plain `str`, raises
   `InvalidArgumentError` before native call.
7. **Observable leaks:** algorithm names only.
8. **Erasure:** not applicable.
9. **Tests:** signature canaries, strict rejection.
10. **Pending risks:** new algorithm = new inventory/canaries.

### `SigningKeyPair.generate(algorithm)` / `_SigningKeyPair.generate(alg)`

1. **Symbol:** classmethod delegating to native generate.
2. **Types:** in `SignatureAlgorithm`; out handle with
   `.algorithm`, `.public_key`, `.sign()`, `.close()`, `.closed`.
3. **Secrets:** private key generated/held only in Rust in
   zeroizing types (compile-time `ZeroizeOnDrop` gates on the
   real secret types in core, RustCrypto and native ML-DSA-65);
   never crosses. Ed25519 uses fallible `try_generate`.
4. **Copies:** public key copied once to wrapper; no Python
   copy of private material.
5. **Ownership:** Rust until `close()`/drop.
6. **Errors:** `InvalidArgumentError`; generation failure
   `SignatureError` generic; mismatch `InternalError`.
7. **Observable leaks:** repr algorithm/closed only.
8. **Erasure:** close/drop zeroizes per holding types; no
   total-zeroization claim.
9. **Tests:** canaries all five, interop both directions.
10. **Pending risks:** no import/export; persistence Phase 4.

### `SigningKeyPair.sign(message)` / `_SigningKeyPair.sign(msg)`

1. **Symbol:** method delegating to native sign.
2. **Types:** in exact `bytes` ≤16 MiB; out `bytes` exact
   signature length.
3. **Secrets:** message/signature public by design; key stays
   in Rust.
4. **Copies:** message borrowed; signature copied out.
5. **Ownership:** caller owns message/signature.
6. **Errors:** closed `ClosedError`; type/length
   `InvalidArgumentError`; backend `SignatureError`.
7. **Observable leaks:** signature itself; no key detail.
8. **Erasure:** Rust intermediates per core types.
9. **Tests:** canaries roundtrip/tamper/limits/closed.
10. **Pending risks:** SLH-DSA slow; no timing promise.

### `VerifyingKey(algorithm, public_key)` / `_VerifyingKey(alg, pk)`, `.to_bytes()`, `.fingerprint()`

1. **Symbol:** constructor plus getters/methods.
2. **Types:** algorithm member + exact-length `bytes`; out
   immutable handle, fresh `bytes` copies, 32 B fingerprint.
3. **Secrets:** public key only.
4. **Copies:** key copied into native handle; fresh copy out.
5. **Ownership:** handle owns its copy.
6. **Errors:** `InvalidArgumentError` for type/length and
   Ed25519 point decoding; ML-DSA/SLH-DSA correct-length
   acceptance does not prove cryptographic validity.
7. **Observable leaks:** public key/fingerprint by design;
   fingerprint domain `verifying-key-fingerprint/v1`, separate
   from KEM, not identity/authentication.
8. **Erasure:** not applicable (public).
9. **Tests:** canaries sizes/fingerprint/cross-algorithm.
10. **Pending risks:** untrusted keys need external trust.

### `VerifyingKey.verify(message, signature)` / `.is_valid(...)`

1. **Symbol:** methods delegating to native verify.
2. **Types:** exact `bytes`, message ≤16 MiB, signature exact
   length; out `None`/`bool`.
3. **Secrets:** none.
4. **Copies:** borrowed inputs.
5. **Ownership:** caller.
6. **Errors:** type/length `InvalidArgumentError`;
   correct-length malformed/non-verifying
   `SignatureVerificationError` (`is_valid` → `False` only
   then); internal `SignatureError`, never silent `False`.
7. **Observable leaks:** validity outcome only.
8. **Erasure:** not applicable.
9. **Tests:** canaries tamper both, interop tamper both ways.
10. **Pending risks:** verification is not sender identity.

### Signature interop helper (test-only, not shipped)

`crates/nexusq-py/examples/signature_interop.rs` +
`ci/signature_interop.py`: fixture seeds only in Rust test
data; files contain only `pk.bin`/`sig.bin`; temporary
directory deleted; not in wheel, no extra `_native` symbols.

## Boundary inventory (Sealed v1 + symmetric AEAD, Phase 3.3, issue #342)

Native functions `sealed_seal` / `sealed_open` and class
`_SymmetricKey` in `nexusq._native`; not public contract.
Sealed v1 is the frozen core artifact (NQSL v1, suite
`0x0001`, X-Wing + HKDF-SHA256 + AES-256-GCM), context
1..1024 UTF-8 bytes without NUL/U+FEFF, plaintext ≤16 MiB,
artifact ≤16,779,397 B; no sender authentication, no replay
protection, context/lengths visible. Symmetric envelope v1
`0x01 || alg_id || nonce[12] || ct || tag[16]` is distinct
from the DerivedKey envelope; neither is interchangeable
with Sealed v1. Core and WASM unchanged; GIL not released.

### `sealed_seal(recipient, context, plaintext)` / `_native.sealed_seal`

1. **Symbol:** public function delegating to native seal.
2. **Types:** `KemPublicKey` X-Wing exactly, context exactly
   `str`, plaintext exactly `bytes` ≤16 MiB; out artifact
   `bytes` (1157 + context + plaintext).
3. **Secrets:** none inbound; ephemeral shared secret and
   derived key stay in core, never cross.
4. **Copies:** inputs borrowed; artifact copied out.
5. **Ownership:** caller owns inputs/artifact.
6. **Errors:** wrong type/algorithm/context/size
   `InvalidArgumentError`; randomness/encryption
   `SealedError` (`randomness_failed`/`encryption_failed`).
7. **Observable leaks:** artifact, context and lengths are
   public by design; no sender identity is created.
8. **Erasure:** core zeroizing intermediates; no total claim.
9. **Tests:** canaries layout/limits/context; Rust+WASM
   interop Python-seals direction.
10. **Pending risks:** recipient key authenticity is the
    caller's out-of-band responsibility.

### `sealed_open(recipient, context, artifact)` / `_native.sealed_open`

1. **Symbol:** public function delegating to native open.
2. **Types:** `KemKeyPair` X-Wing exactly, context exactly
   `str`, artifact exactly `bytes` ≤16,779,397; out plaintext
   `bytes`.
3. **Secrets:** recipient private key stays in the Phase 3.1
   handle's `hybrid::KeyPair`; no seed copy to Python/files.
4. **Copies:** inputs borrowed; plaintext copied out of the
   Rust zeroizing buffer into Python `bytes`.
5. **Ownership:** handle owns key until close/drop.
6. **Errors:** closed `ClosedError`; caller input
   `InvalidArgumentError`; `SealedError` codes
   `unsupported_suite`/`invalid_artifact` structural, one
   identical generic `open_failed` afterwards (wrong context,
   wrong recipient, cryptographic tampering indistinguishable).
7. **Observable leaks:** success/failure and code class only;
   opening does not authenticate the sender.
8. **Erasure:** Rust plaintext zeroizing until copy-out;
   CPython `bytes` not guaranteed zeroized.
9. **Tests:** canaries tamper positions/code equality;
   Rust+WASM interop Python-opens direction.
10. **Pending risks:** no replay protection by design.

### `SymmetricAlgorithm`

1. **Symbol:** `SymmetricAlgorithm(StrEnum)`; native receives
   only the member value string.
2. **Types:** values `aes-256-gcm`, `chacha20-poly1305`.
3. **Secrets:** public.
4. **Copies:** singletons; value string public.
5. **Ownership:** Python; no Rust state.
6. **Errors:** non-member, including plain `str`, raises
   `InvalidArgumentError` before native call.
7. **Observable leaks:** algorithm names only.
8. **Erasure:** not applicable.
9. **Tests:** sealed/symmetric canaries, strict rejection.
10. **Pending risks:** new algorithm = new envelope id,
    inventory and canaries.

### `SymmetricKey.generate(algorithm)` / `_SymmetricKey.generate(alg)`

1. **Symbol:** classmethod delegating to native generate;
   the only creation path in this phase.
2. **Types:** in `SymmetricAlgorithm`; out handle with
   `.algorithm`, `.seal()`, `.open()`, `.close()`, `.closed`.
3. **Secrets:** 32 B key generated by fallible OS RNG in
   Rust, held in `Zeroizing<[u8; 32]>`; never crosses. No raw
   import/export, no derivation from `SharedSecret`.
4. **Copies:** no Python copy of key material.
5. **Ownership:** Rust until `close()`/drop.
6. **Errors:** `InvalidArgumentError`; randomness failure
   generic `AeadError`, never panic.
7. **Observable leaks:** repr algorithm/closed only.
8. **Erasure:** close/drop zeroizes the holding buffer; no
   total-zeroization claim.
9. **Tests:** canaries both algorithms, copy/pickle/closed.
10. **Pending risks:** persistence/import-export is Phase 4.

### `SymmetricKey.seal(plaintext, aad)` / `.open(sealed, aad)`

1. **Symbol:** methods delegating to native seal/open.
2. **Types:** exact `bytes`, plaintext ≤16 MiB, aad ≤8192 B,
   sealed ≤16 MiB+30; out envelope/plaintext `bytes`.
3. **Secrets:** key and nonce stay in Rust; nonce random per
   seal, never controlled or exposed separately.
4. **Copies:** inputs borrowed; result copied out.
5. **Ownership:** caller owns inputs/results.
6. **Errors:** closed `ClosedError`; type/length
   `InvalidArgumentError`; wrong key/AAD, tampering, unknown
   version, other-algorithm envelope and impossible length
   one generic `AeadError`.
7. **Observable leaks:** envelope length only; internal AAD
   binds domain + algorithm id + length-prefixed user AAD.
8. **Erasure:** Rust intermediates per core types; returned
   plaintext leaves the wiping perimeter.
9. **Tests:** canaries roundtrip/tamper/cross-algorithm;
   Rust envelope format tests with known key (no key crosses
   to Python/files; cross-handle interop out of scope here).
10. **Pending risks:** envelope is Python-local v1, not a
    universal format.

### `SealedError`

1. **Symbol:** public exception, `NexusQError` + `ValueError`.
2. **Types:** fixed message plus stable `code` in
   {`unsupported_suite`, `invalid_artifact`, `open_failed`,
   `randomness_failed`, `encryption_failed`}.
3. **Secrets:** none; messages never embed input or detail.
4. **Copies:** not applicable.
5. **Ownership:** Python.
6. **Errors:** unknown code rejected at construction.
7. **Observable leaks:** failure class only, as documented.
8. **Erasure:** not applicable.
9. **Tests:** canaries assert code/message/args equality for
   `open_failed` across causes.
10. **Pending risks:** new core codes need explicit mapping.

### Sealed interop helpers (test-only, not shipped)

`crates/nexusq-py/examples/sealed_interop.rs` +
`ci/sealed_interop.py` + `ci/sealed_wasm_interop.mjs`:
fixture seed only in Rust test data; files/hex lines contain
only public keys and artifacts; WASM side loads the committed
`site/playground/pkg` package under existing provenance via
Node, nothing recompiled; temporary directories deleted; not
in wheel, no extra `_native` symbols.

## Phase gates

- [x] Phase 1.1 (#302): redacted `Debug` for secret-bearing Rust
  types in the exposed scope; canary tests green in GitHub Actions.
- [x] Phase 1.2 (#83): zeroization/lifecycle for the exposed scope
  (A1/A2, A3/M5, M6, M3, M1+M2+M7, M4 merged); destroy wipes prior
  material; claims reviewed. Issue #83 itself remains open for the
  remaining scope.
- [x] Phase 1.3 (issue #337): this inventory completed for the
  initial `_native` surface, the secret-crossing contract written,
  and the A4 password extractor implemented for the existing
  password entry point (`Vault.create`).
- [ ] No PR exposing unlock, keys or decrypt to Python merges
  before the Phase 1 gate is met and its inventory entries exist.
- [ ] Phase 3.1 (#340): KEM handle inventory entries above,
  non-exposure canaries in the wheel job and Rust↔Python interop
  in both directions for all four algorithms, validated only in
  GitHub Actions. Green CI is not merge authorization, and this
  does not close #87 or #83 globally.
