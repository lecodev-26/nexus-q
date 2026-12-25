# NEXUS-Q Python SDK


> **Active product, in development.** By explicit project decision on 2026-12-18, Python left maintenance mode and is being rebuilt as a complete NEXUS-Q product (SDK, CLI, vault, server) under the [governance and API contract](../../docs/python/README.md). The binding currently in this repository and on PyPI is still the historical, limited surface described below: it does not yet provide the complete product, whose first release is targeted at 4.2.0, and it is not recommended for new production deployments until that release ships. All other legacy bindings remain in maintenance mode.

Python bindings for NEXUS-Q using PyO3. The binding is a thin native wrapper
over `nexusq-core`; it does not reimplement cryptography or business logic.

## Requirements

- Python 3.11 or newer (`abi3-py311` wheel).
- Rust 1.85 or newer.
- `maturin` for building/installing the extension.

## Development build

From the repository root:

```bash
cd crates/nexusq-py
maturin develop
```

The resulting package is imported as `nexusq`; the native
boundary is the private `nexusq._native` module.

## Current API

```python
import nexusq

print(nexusq.__version__)
print(nexusq.version())

vault = nexusq.Vault.create("my.nqv", "password", "my-label")
print(vault.path)
print(vault.format_version)
```

The current binding exposes:

- `nexusq.__version__` (from Cargo, the single version source)
- `nexusq.version()`
- `nexusq.backend_info()`
- `nexusq.Vault.create(path, password, label=None)`
- `Vault.path`
- `Vault.format_version`
- Typed exceptions: `NexusQError`, `InvalidArgumentError`
  (`code="invalid_argument"`), `VaultError`
  (`code="vault_error"`), `InternalError`
  (`code="internal_error"`), with sanitized messages

## Architecture

Python calls `nexusq-core` directly through PyO3. This differs from the C-ABI
family (C, C++, Go and Ruby), which shares `libnexusq` as its ABI boundary.
The semantics are still defined by the same Rust core.

More operations will be exposed as the public Rust API grows.

## Backend capability reporting

`nexusq.backend_info()` returns a small stable contract:
`backend` (the provider actually compiled in: `rustcrypto` for
official wheels, `native` for native opt-in source builds),
`backend_version`, and `build_variant` (`official` or
`native-opt-in`). `backend_version` is currently `None`: neither
backend exposes an independent verifiable component version
distinct from the NEXUS-Q release version, so none is invented or
borrowed from it. Native builds must be requested explicitly with
`--features native-backend`; this is a build-time choice, not
runtime dispatch, and CI builds that variant to verify its
identification.

## Sensitive data handling and zeroization

Passwords and any future key material passed through the Python binding are
treated as sensitive by the Rust core (`Zeroizing` / `zeroize` features).

Callers **must**:

- Avoid keeping passwords or key material in Python strings longer than
  necessary (Python strings are immutable and may be interned or remain in
  memory).
- Prefer short-lived local variables and avoid logging or serializing secrets.
- Be aware that CPython does not provide a portable secure-wipe for arbitrary
  Python objects; the binding therefore relies on the Rust core for zeroization
  of internal buffers.

Password entry points accept `str | bytes | bytearray` through a single
extractor (see `docs/python/SECRET_CROSSING_CONTRACT.md` in the repository):
the password is copied into a `Zeroizing` Rust buffer for the duration of the
call, and a caller-supplied `bytearray` is overwritten with zeros best-effort
immediately after copying, including on defined failure paths. Original
`str` and `bytes` objects are immutable and cannot be wiped by the binding;
pass a `bytearray` you control if you need wipeable input. No total
zeroization and no single-physical-copy guarantee is claimed: CPython and
core internals may hold copies outside the extractor's control. Future APIs
that return key material will document explicit ownership and clearing
requirements.
