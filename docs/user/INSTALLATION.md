# Installation

NEXUS-Q v4.1.2 is the current published release. This matrix was checked on 2026-10-28. Registry availability is not proof that every package was built from the same Git commit; release provenance and artifact hashes are documented in `docs/V4_RELEASE.md`. The v4.1.1 tag/provenance caveat is historical.

## Supported installation paths

| Component | Install |
|---|---|
| Rust library (all-in-one metacrate) | `cargo add nexusq@4.1.2` — [crates.io](https://crates.io/crates/nexusq) |
| Rust library (core only) | `cargo add nexusq-core@4.1.2` — [crates.io](https://crates.io/crates/nexusq-core) |
| Rust kernels | `cargo add nexusq-kernels@4.1.2` — [crates.io](https://crates.io/crates/nexusq-kernels) |
| Rust ML-KEM | `cargo add nexusq-ml-kem@4.1.2` — [crates.io](https://crates.io/crates/nexusq-ml-kem) |
| Rust ML-DSA | `cargo add nexusq-ml-dsa@4.1.2` — [crates.io](https://crates.io/crates/nexusq-ml-dsa) |
| Rust CLI | `cargo install nexusq-cli --version 4.1.2` — [crates.io](https://crates.io/crates/nexusq-cli) |
| Rust server | `cargo install nexusq-server --version 4.1.2` — [crates.io](https://crates.io/crates/nexusq-server) |
| C ABI | Build `nexusq-c` from source or use the versioned native runtime assets attached to the [GitHub release](https://github.com/lecodev-26/nexus-q/releases/tag/v4.1.2). |

The `nexusq` metacrate groups the published Rust library crates (`nexusq-core`, `nexusq-kernels`, `nexusq-ml-kem`, `nexusq-ml-dsa`) so a single `cargo add nexusq` pulls them all in; prefer individual crates for a minimal dependency tree. The Rust CLI and server are independently installable.

## Historical packages — maintenance mode

Previously published packages for Python, Go, Java, Kotlin, PHP, Ruby, TypeScript/Node.js, .NET, Swift and Dart are retained in their respective registries. They are not part of the actively maintained release scope, may expose only a limited subset of the Rust engine, and are not recommended for new production deployments. No routine updates or new releases are planned; existing packages are not being removed or unpublished. See [Legacy language bindings](../legacy-bindings/README.md) for details.

## From source

Requirements:

- Rust 1.88 or newer for v4.1.2 (`rust-version = "1.88"` in the release-tag `Cargo.toml`). The Rust 1.88.0 MSRV pipeline passed on the exact release commit: [CI run 40458251043](https://github.com/lecodev-26/nexus-q/actions/runs/40458251043).
- Git.

Build:

    cargo build --workspace --release

The resulting binaries are target/release/nexusq and target/release/nexusq-server.

## Release archive

Create the portable release package:

    cargo build --workspace --release
    ./deploy/package-release.sh

The package contains versioned binaries, a non-secret server configuration example, deployment/server documentation, and SHA-256 manifests.

Verify both the archive checksum and the internal manifest before installation.

## Installation layout

A portable deployment can use:

    /opt/nexusq/bin/nexusq
    /opt/nexusq/bin/nexusq-server
    /etc/nexusq/server.env
    /var/lib/nexusq/vault.nqx
    /var/log/nexusq/

The exact filesystem layout is an operational convention, not a package-manager requirement.

## Production prerequisites

Before starting the server:

1. Create or provision the vault.
2. Create a production bearer token with at least 32 bytes of entropy.
3. Store the token outside source control.
4. Set restrictive permissions on the configuration and vault.
5. Keep the server bound to loopback unless a trusted TLS termination layer is present.
6. Configure a supervisor to allow graceful SIGTERM/SIGINT shutdown.

Docker, systemd, .deb and .rpm packaging are not required by the current deployment boundary. Historical language-binding packages are not part of routine releases.


The reproducible [GitHub v4.1.2 release](https://github.com/lecodev-26/nexus-q/releases/tag/v4.1.2) includes versioned C ABI runtime archives and
direct per-platform assets, each with `include/nexusq.h` and the matching library
(`lib/libnexusq.so`, `lib/libnexusq.dylib`, or `lib/nexusq.dll`). These ordinary
SDK artifacts use the default RustCrypto provider. The separate native-backend
CI artifacts are experimental and are not substituted into ordinary SDK packages.
See [native runtime packaging](../NATIVE_RUNTIME_PACKAGING.md) for exact targets,
ABI/libc limits, download behavior, and remaining platform limitations.
