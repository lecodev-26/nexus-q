# #87-Python — FFI boundary checklist and inventory

Boundary inventory for the Python-specific scope of issue #87 (FFI/SDK
secret ownership), completed for the initial surface in Phase 1.3
(issue #337) and updated in Phase 2.1 (issue #338). This document covers **only** the Python boundary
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
  (No decrypt/open surface exists yet.)
- [x] Passwords enter only through the A4 extractor: `str | bytes |
  bytearray`, minimized intermediate copies, `Zeroizing` Rust
  buffer, best-effort wipe of the caller's `bytearray`, never via
  argv, never logged. Immutable `str`/`bytes` originals cannot be
  wiped; see the contract.
- [x] Secret-bearing objects: redacted `repr`, no pickle/copy/
  deepcopy, no writable `__dict__`, idempotent `close()`/`lock()`,
  typed error on use after close; locking a vault invalidates
  derived handles. (Applies from the first secret-bearing object;
  the current `Vault` handle holds no secret.)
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
   `VaultError`, `InternalError` in
   `crates/nexusq-py/python/nexusq/exceptions.py`, raised by the
   public package layer mapping native boundary errors.
2. **Types:** Python exception classes with a stable `code: str`
   (`nexusq_error`, `invalid_argument`, `vault_error`,
   `internal_error`) defined by each class and exposed as a
   read-only property; the constructor takes only the message,
   so a code cannot be supplied or overwritten by callers. Codes
   are independent of the message text.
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
   `InternalError("internal error")`.
7. **Observable leaks:** type, code and sanitized message only;
   canary-tested including the vault directory path.
8. **Erasure:** not applicable; nothing secret is stored.
9. **Tests:** wheel smoke test asserts types, all four codes,
   that codes cannot be set via the constructor or assigned,
   sanitized messages and canary absence on success-adjacent
   failure paths (core failure, validation failure, invalid
   types, lone surrogate), and that reworded native errors keep
   their category-based classification.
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
