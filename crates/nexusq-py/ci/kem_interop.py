"""Phase 3.1 (#340) Rust<->Python KEM interoperability checks.

Usage: ``kem_interop.py <path-to-kem_interop-example-binary>``

For every algorithm, in both directions, equality of the shared
secret is proven by cross-opening an AEAD sealed value, never by
comparing raw secret material. Only public or sealed values
cross through files (``pk.bin``, ``ct.bin``, ``sealed.bin``) in
a temporary directory that is deleted afterwards, including on
failure. No seed, private key, shared secret or derived key is
written to disk, passed in argv or printed.

Helper modes (args: ``<mode> <algorithm> <directory>``):

- ``fixture-pk``: the Rust fixture (seed only in Rust test data)
  writes its public key to ``pk.bin``.
- ``open-sealed``: the Rust fixture decapsulates ``ct.bin``,
  derives with the fixed context below and opens ``sealed.bin``
  with the fixed AAD, verifying the fixed plaintext internally.
- ``encapsulate-to``: Rust encapsulates to the ``pk.bin``
  written by Python and writes ``ct.bin`` and ``sealed.bin``
  (same fixed context, AAD and plaintext).
"""

import subprocess
import sys
import tempfile
from pathlib import Path

from nexusq import KemAlgorithm, KemKeyPair, KemPublicKey

CONTEXT = b"interop-context"
AAD = b"interop-aad"
PLAINTEXT = b"interop-plaintext"


def run_helper(helper, mode, algorithm, directory):
    result = subprocess.run(
        [str(helper), mode, algorithm.value, str(directory)],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        # Mode and algorithm only: helper output is never echoed,
        # so nothing from the fixture side can leak into CI logs.
        raise AssertionError(
            f"kem_interop helper failed: mode={mode} "
            f"algorithm={algorithm.value} exit={result.returncode}"
        )


def read_file(directory, name):
    data = (directory / name).read_bytes()
    assert data, f"empty interop file {name}"
    return data


def python_to_rust(helper, algorithm):
    # Rust fixture publishes its public key; Python encapsulates,
    # derives and seals; Rust decapsulates and opens.
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        run_helper(helper, "fixture-pk", algorithm, directory)
        public = KemPublicKey(algorithm, read_file(directory, "pk.bin"))
        ciphertext, secret = public.encapsulate()
        with secret:
            with secret.derive_key(CONTEXT) as key:
                sealed = key.seal(PLAINTEXT, aad=AAD)
        (directory / "ct.bin").write_bytes(ciphertext)
        (directory / "sealed.bin").write_bytes(sealed)
        run_helper(helper, "open-sealed", algorithm, directory)


def rust_to_python(helper, algorithm):
    # Python generates the key pair; Rust encapsulates, derives
    # and seals; Python decapsulates and opens.
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        with KemKeyPair.generate(algorithm) as key_pair:
            (directory / "pk.bin").write_bytes(key_pair.public_key)
            run_helper(helper, "encapsulate-to", algorithm, directory)
            ciphertext = read_file(directory, "ct.bin")
            sealed = read_file(directory, "sealed.bin")
            secret = key_pair.decapsulate(ciphertext)
            with secret:
                with secret.derive_key(CONTEXT) as key:
                    opened = key.open(sealed, aad=AAD)
            assert opened == PLAINTEXT, algorithm.value


def main(argv):
    if len(argv) != 2:
        raise SystemExit("usage: kem_interop.py <kem_interop-helper-path>")
    helper = Path(argv[1])
    if not helper.is_file():
        raise SystemExit("kem_interop helper binary not found")
    for algorithm in KemAlgorithm:
        python_to_rust(helper, algorithm)
        rust_to_python(helper, algorithm)
    print("KEM Rust<->Python interop ok")


if __name__ == "__main__":
    main(sys.argv)
