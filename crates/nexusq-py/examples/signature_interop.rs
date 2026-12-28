//! CI-only Rust<->Python signature interop helper (Phase 3.2,
//! #341). Not part of the public API or the wheel. Fixture seeds
//! live only here (Rust test data); files exchanged with Python
//! contain only public keys, messages and signatures — never
//! seeds or private keys.
use nexusq_core::crypto::pq_sign::{
    self, MlDsa44KeyPair, MlDsa65KeyPair, MlDsa87KeyPair, SlhDsaShake128fKeyPair,
};
use nexusq_core::crypto::sign;
use std::path::PathBuf;

const MESSAGE: &[u8] = b"signature-interop-message";

enum Fixture {
    MlDsa44(MlDsa44KeyPair),
    MlDsa65(MlDsa65KeyPair),
    MlDsa87(MlDsa87KeyPair),
    Slh(SlhDsaShake128fKeyPair),
    Ed25519(Box<sign::KeyPair>),
}
fn fixture(alg: &str) -> Fixture {
    match alg {
        "ml-dsa-44" => {
            Fixture::MlDsa44(MlDsa44KeyPair::from_secret_key(&[0x11u8; 32]).expect("fixture"))
        }
        "ml-dsa-65" => {
            Fixture::MlDsa65(MlDsa65KeyPair::from_secret_key(&[0x22u8; 32]).expect("fixture"))
        }
        "ml-dsa-87" => {
            Fixture::MlDsa87(MlDsa87KeyPair::from_secret_key(&[0x33u8; 32]).expect("fixture"))
        }
        // SLH-DSA has no seed-only reconstruction in the core API:
        // the serialized secret key embeds pk_seed || pk_root, and
        // `from_secret_key` trusts those embedded public parts
        // instead of recomputing pk_root from the secret seeds.
        // Arbitrary fixture bytes therefore form an inconsistent
        // key pair whose signatures cannot verify. Generate a
        // consistent pair instead; cross-verification, not a
        // deterministic KAT, is what this helper proves.
        "slh-dsa-shake-128f" => {
            Fixture::Slh(SlhDsaShake128fKeyPair::try_generate().expect("fixture"))
        }
        "ed25519" => Fixture::Ed25519(Box::new(sign::KeyPair {
            signing: sign::SigningKey::from_bytes(&[0x55u8; 32]).expect("fixture"),
            verifying: sign::SigningKey::from_bytes(&[0x55u8; 32])
                .expect("fixture")
                .verifying_key(),
        })),
        _ => panic!("unknown algorithm"),
    }
}
fn fixture_pk_and_sig(alg: &str) -> (Vec<u8>, Vec<u8>) {
    // One fixture instance for both values: constructing the pair
    // twice only worked while every fixture was seed-deterministic.
    match fixture(alg) {
        Fixture::MlDsa44(p) => (p.public_key(), p.try_sign(MESSAGE).expect("sign")),
        Fixture::MlDsa65(p) => (p.public_key(), p.try_sign(MESSAGE).expect("sign")),
        Fixture::MlDsa87(p) => (p.public_key(), p.try_sign(MESSAGE).expect("sign")),
        Fixture::Slh(p) => (p.public_key(), p.try_sign(MESSAGE).expect("sign")),
        Fixture::Ed25519(p) => (
            p.verifying.to_bytes().to_vec(),
            p.signing.sign(MESSAGE).to_bytes().to_vec(),
        ),
    }
}
fn verify(alg: &str, pk: &[u8], signature: &[u8]) -> bool {
    match alg {
        "ml-dsa-44" => pq_sign::ml_dsa_44_verify(pk, MESSAGE, signature).is_ok(),
        "ml-dsa-65" => pq_sign::ml_dsa_65_verify(pk, MESSAGE, signature).is_ok(),
        "ml-dsa-87" => pq_sign::ml_dsa_87_verify(pk, MESSAGE, signature).is_ok(),
        "slh-dsa-shake-128f" => pq_sign::slh_dsa_shake_128f_verify(pk, MESSAGE, signature).is_ok(),
        "ed25519" => {
            let vk = sign::VerifyingKey::from_bytes(pk).expect("pk");
            let sig = sign::Signature::from_bytes(signature).expect("sig");
            vk.verify(MESSAGE, &sig).is_ok()
        }
        _ => panic!("unknown algorithm"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (mode, alg, dir) = (&args[1], args[2].as_str(), PathBuf::from(&args[3]));
    std::fs::create_dir_all(&dir).expect("dir");
    match mode.as_str() {
        "fixture-sign" => {
            let (pk, sig) = fixture_pk_and_sig(alg);
            // Guard against an inconsistent fixture key pair: the
            // signature must verify in Rust before Python sees it.
            // Only the algorithm name is reported, never key data.
            assert!(
                verify(alg, &pk, &sig),
                "fixture self-verify failed: algorithm={alg}"
            );
            std::fs::write(dir.join("pk.bin"), pk).expect("write pk");
            std::fs::write(dir.join("sig.bin"), sig).expect("write sig");
        }
        "verify" => {
            let pk = std::fs::read(dir.join("pk.bin")).expect("pk");
            let sig = std::fs::read(dir.join("sig.bin")).expect("sig");
            assert!(verify(alg, &pk, &sig), "verify failed: algorithm={alg}");
            let mut bad = sig.clone();
            bad[0] ^= 0x01;
            assert!(!verify(alg, &pk, &bad), "tamper accepted: algorithm={alg}");
        }
        _ => panic!("unknown mode"),
    }
}
