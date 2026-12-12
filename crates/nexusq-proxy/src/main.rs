//! `nexusq-proxy` binary: hybrid TLS 1.3 reverse proxy (issue #238).
//! See `docs/PROXY.md`.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use nexusq_proxy::config::{Limits, ProxyConfig};
use nexusq_proxy::upstream::Cidr;

/// Post-quantum hybrid TLS 1.3 reverse proxy. Terminates TLS with
/// X25519MLKEM768 preferred and forwards HTTP/1.1 to a fixed
/// loopback/private upstream (e.g. nginx).
#[derive(Parser, Debug)]
#[command(name = "nexusq-proxy", version, about)]
struct Args {
    /// Address to listen on for TLS connections.
    #[arg(long, env = "NEXUSQ_PROXY_LISTEN", default_value = "0.0.0.0:8443")]
    listen: SocketAddr,

    /// Fixed upstream host:port serving plain HTTP/1.1. Must resolve
    /// exclusively to loopback/private addresses.
    #[arg(long, env = "NEXUSQ_PROXY_UPSTREAM", default_value = "127.0.0.1:8080")]
    upstream: String,

    /// Certificate chain PEM (operator-supplied; no ACME in v1).
    #[arg(long, env = "NEXUSQ_PROXY_CERT")]
    cert: PathBuf,

    /// Private key PEM. On Unix its mode must be exactly 0400 or 0600.
    #[arg(long, env = "NEXUSQ_PROXY_KEY")]
    key: PathBuf,

    /// Fail-closed: offer only X25519MLKEM768. Clients that cannot
    /// negotiate the hybrid group cannot connect; no classical
    /// fallback, silent or otherwise.
    #[arg(long, env = "NEXUSQ_PROXY_HYBRID_ONLY")]
    hybrid_only: bool,

    /// Log the full client IP per connection. Off by default: logs
    /// then contain only connection ID, TLS group and classification.
    /// Client IPs are personal data; enable only if you need them and
    /// your log retention/privacy policy covers it.
    #[arg(long = "log-peer-ip", env = "NEXUSQ_PROXY_LOG_PEER_IP")]
    log_peer_ip: bool,

    /// Restrict upstream destinations to these CIDRs (repeatable).
    /// Only loopback/private destinations can ever be allowed: public,
    /// link-local, multicast, broadcast, unspecified and metadata
    /// addresses are always refused, even if listed here.
    #[arg(long = "allow-upstream", env = "NEXUSQ_PROXY_ALLOW_UPSTREAM")]
    allow_upstream: Vec<Cidr>,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let config = ProxyConfig {
        listen: args.listen,
        upstream: args.upstream,
        cert_path: args.cert,
        key_path: args.key,
        hybrid_only: args.hybrid_only,
        log_peer_ip: args.log_peer_ip,
        allow_upstream: args.allow_upstream,
        limits: Limits::default(),
    };
    match nexusq_proxy::run(config).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("nexusq-proxy: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
