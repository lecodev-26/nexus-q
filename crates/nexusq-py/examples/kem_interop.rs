//! CI-only Rust<->Python KEM interop helper (Phase 3.1, #340).
//! Not part of the public API or the wheel. Fixture seeds live only
//! here (Rust test data); files exchanged with Python contain only
//! public keys, ciphertexts, AAD/test data and sealed messages —
//! never seeds, private keys, SharedSecret or DerivedKey material.
use nexusq_core::crypto::aead::{self, Algorithm};
use nexusq_core::crypto::hash::sha256;
use nexusq_core::crypto::kdf::hkdf_sha256_len;
use nexusq_core::crypto::kem::{hybrid, ml_kem_512, ml_kem_768};
use nexusq_core::crypto::kem_1024;
use nexusq_core::crypto::random::{OsRandomSource, RandomSource};
use std::path::PathBuf;
use zeroize::Zeroizing;

const CONTEXT: &[u8] = b"interop-context";
const AAD: &[u8] = b"interop-aad";
const PLAINTEXT: &[u8] = b"interop-plaintext";

fn derive(secret: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut salt_input = b"NEXUS-Q/Python/derive-key/v1".to_vec();
    salt_input.extend_from_slice(&(CONTEXT.len() as u32).to_be_bytes());
    salt_input.extend_from_slice(CONTEXT);
    let salt = sha256(&salt_input);
    let mut info = b"NEXUS-Q/Python/derived-key/v1".to_vec();
    info.extend_from_slice(&0u32.to_be_bytes());
    hkdf_sha256_len(secret, Some(&salt), &info, 32).expect("derive")
}
fn aad() -> Vec<u8> {
    let mut out = b"NEXUS-Q/Python/AEAD/v1".to_vec();
    out.push(0x01);
    out.extend_from_slice(&(AAD.len() as u32).to_be_bytes());
    out.extend_from_slice(AAD);
    out
}
fn seal(secret: &[u8]) -> Vec<u8> {
    let key = derive(secret);
    let nonce = aead::random_nonce(&OsRandomSource::new()).expect("nonce");
    let ct =
        aead::encrypt(Algorithm::ChaCha20Poly1305, &key, &nonce, &aad(), PLAINTEXT).expect("seal");
    let mut out = vec![0x01];
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}
fn open(secret: &[u8], sealed: &[u8]) {
    assert!(sealed.len() >= 29 && sealed[0] == 0x01, "bad sealed");
    let key = derive(secret);
    let pt = aead::decrypt(
        Algorithm::ChaCha20Poly1305,
        &key,
        &sealed[1..13],
        &aad(),
        &sealed[13..],
    )
    .expect("open");
    assert_eq!(pt, PLAINTEXT);
}

// Fixture keypairs from fixed seeds (Rust-only test data).
enum Fixture {
    Seed512(Zeroizing<Vec<u8>>, Vec<u8>),
    Pair768(ml_kem::DecapsulationKey768, Vec<u8>),
    XWing(hybrid::KeyPair),
    Hybrid(kem_1024::KeyPair),
}
fn fixture(alg: &str) -> Fixture {
    match alg {
        "ml-kem-512" => {
            let seed = Zeroizing::new(vec![0x11u8; 64]);
            let pk = ml_kem_512::public_key_from_secret_seed(&seed).expect("pk");
            Fixture::Seed512(seed, pk)
        }
        "ml-kem-768" => {
            use ml_kem::FromSeed as _;
            let (secret, public) =
                ml_kem::MlKem768::from_seed(&ml_kem::array::Array::from([0x22u8; 64]));
            Fixture::Pair768(secret, ml_kem_768::public_key_bytes(&public))
        }
        "x-wing" => Fixture::XWing(hybrid::from_secret_key_bytes(&[0x33u8; 32]).expect("xwing")),
        "hybrid-ml-kem-1024-x25519" => {
            Fixture::Hybrid(kem_1024::from_secret_key_bytes(&[0x44u8; 96]).expect("hybrid"))
        }
        _ => panic!("unknown algorithm"),
    }
}
fn fixture_pk(alg: &str) -> Vec<u8> {
    match fixture(alg) {
        Fixture::Seed512(_, pk) | Fixture::Pair768(_, pk) => pk,
        Fixture::XWing(p) => p.public_key_bytes(),
        Fixture::Hybrid(p) => p.public_key_bytes(),
    }
}
fn fixture_decapsulate(alg: &str, ct: &[u8]) -> Zeroizing<[u8; 32]> {
    match fixture(alg) {
        Fixture::Seed512(seed, _) => ml_kem_512::decapsulate(&seed, ct).expect("decap"),
        Fixture::Pair768(secret, _) => ml_kem_768::decapsulate(&secret, ct).expect("decap"),
        Fixture::XWing(p) => hybrid::decapsulate(&p, ct).expect("decap"),
        Fixture::Hybrid(p) => kem_1024::decapsulate(&p, ct).expect("decap"),
    }
}
fn encapsulate(alg: &str, pk: &[u8]) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
    match alg {
        "ml-kem-512" => ml_kem_512::encapsulate(pk).expect("encap"),
        "ml-kem-768" => {
            let k = ml_kem_768::public_key_from_bytes(pk).expect("pk");
            ml_kem_768::encapsulate(&k)
        }
        "x-wing" => hybrid::encapsulate(pk).expect("encap"),
        "hybrid-ml-kem-1024-x25519" => kem_1024::encapsulate(pk).expect("encap"),
        _ => panic!("unknown algorithm"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (mode, alg, dir) = (&args[1], args[2].as_str(), PathBuf::from(&args[3]));
    std::fs::create_dir_all(&dir).expect("dir");
    match mode.as_str() {
        "fixture-pk" => std::fs::write(dir.join("pk.bin"), fixture_pk(alg)).expect("write pk"),
        "open-sealed" => {
            let ct = std::fs::read(dir.join("ct.bin")).expect("ct");
            let sealed = std::fs::read(dir.join("sealed.bin")).expect("sealed");
            open(&*fixture_decapsulate(alg, &ct), &sealed);
        }
        "encapsulate-to" => {
            let pk = std::fs::read(dir.join("pk.bin")).expect("pk");
            let (ct, ss) = encapsulate(alg, &pk);
            std::fs::write(dir.join("ct.bin"), ct).expect("write ct");
            std::fs::write(dir.join("sealed.bin"), seal(&*ss)).expect("write sealed");
        }
        _ => panic!("unknown mode"),
    }
}
