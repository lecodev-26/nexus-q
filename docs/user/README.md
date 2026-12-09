# NEXUS-Q User Guide

NEXUS-Q is a Rust-based cryptographic security engine with a CLI, library API, authenticated HTTP server, and native bindings.

**Project status:** the V4 native backend is experimental and opt-in. It is wired into `nexusq-core` behind the `native-backend` feature, but the default core build, CLI, server and SDK production paths continue to use RustCrypto. The repository and its engineering releases do not claim production readiness, independent audit, or FIPS validation. See the root README and [`docs/performance/NATIVE_BACKEND_FEATURE.md`](../performance/NATIVE_BACKEND_FEATURE.md) for the current boundary.

This guide describes the current implemented surface. Features described as CI-only, planned, hardware-dependent, or future are not presented as available local features.

## Start here

1. [Getting Started](GETTING_STARTED.md)
2. [Installation](INSTALLATION.md)
3. [CLI Guide](CLI.md)
4. [CLI JSON Output](CLI_JSON.md)
5. [Vault Guide](VAULT.md)
6. [Crypto Guide](CRYPTO.md)
7. [Identity Guide](IDENTITY.md)
8. [API Guide](API.md)
9. [SDK Guide](SDK.md)
10. [Hardware Guide](HARDWARE.md)
11. [Security Guide](SECURITY.md)
12. [Deployment Guide](DEPLOYMENT.md)
13. [Troubleshooting](TROUBLESHOOTING.md)

## Current support boundary

The supported product includes the Rust core, CLI, authenticated HTTP server and C ABI for native interoperability. Historical language bindings are retained in maintenance mode and are not recommended for new production deployments; see the [legacy bindings inventory](../legacy-bindings/README.md).

The default server bind is loopback. Remote exposure requires a trusted TLS termination boundary; NEXUS-Q does not terminate TLS itself.

## Security rule

Never put production passwords, bearer tokens, private keys, vault files, or generated logs into source control or documentation. Examples use placeholders only.


## Project maintenance scope

Rust is the sole actively maintained development ecosystem. Historical language bindings are retained in maintenance mode; see [Legacy language bindings](../legacy-bindings/README.md).
