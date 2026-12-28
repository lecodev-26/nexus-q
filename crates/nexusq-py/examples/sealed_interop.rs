//! CI-only Rust<->Python Sealed v1 interop helper (Phase 3.3,
//! #342). Not part of the public API or the wheel. The fixture
//! seed lives only here (Rust test data); files exchanged with
//! Python contain only a public key and Sealed artifacts —
//! never seeds, private keys or plaintext files.
use nexusq_core::crypto::kem::hybrid;
use nexusq_core::crypto::sealed;
use std::path::PathBuf;

const CONTEXT: &str = "sealed-interop-context";
const PLAINTEXT: &[u8] = b"sealed-interop-plaintext";

fn fixture() -> hybrid::KeyPair {
    hybrid::from_secret_key_bytes(&[0x66u8; 32]).expect("fixture")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (mode, dir) = (args[1].as_str(), PathBuf::from(&args[2]));
    std::fs::create_dir_all(&dir).expect("dir");
    match mode {
        // Python seals to this fixture public key.
        "fixture-pk" => {
            std::fs::write(dir.join("pk.bin"), fixture().public_key_bytes()).expect("write pk");
        }
        // Rust opens the artifact Python sealed to the fixture.
        "fixture-open" => {
            let artifact = std::fs::read(dir.join("artifact.bin")).expect("artifact");
            let opened = sealed::open(&fixture(), CONTEXT, &artifact).expect("open");
            assert_eq!(opened.as_slice(), PLAINTEXT, "plaintext mismatch");
            assert!(
                sealed::open(&fixture(), "wrong-context", &artifact).is_err(),
                "wrong context accepted"
            );
            let mut bad = artifact.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0x01;
            assert!(
                sealed::open(&fixture(), CONTEXT, &bad).is_err(),
                "tamper accepted"
            );
        }
        // Rust seals to the public key Python generated.
        "seal-to-pk" => {
            let pk = std::fs::read(dir.join("pk.bin")).expect("pk");
            let artifact = sealed::seal(&pk, CONTEXT, PLAINTEXT).expect("seal");
            std::fs::write(dir.join("artifact.bin"), artifact).expect("write artifact");
        }
        _ => panic!("unknown mode"),
    }
}
