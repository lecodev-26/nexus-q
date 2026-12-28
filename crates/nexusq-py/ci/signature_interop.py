"""Phase 3.2 (#341) Rust<->Python signature interop checks.

Usage: ``signature_interop.py <path-to-signature_interop-helper>``

Both directions for every algorithm. Only public keys,
messages and signatures cross through files in a temporary
directory deleted afterwards. No seed or private key is
written to disk, passed in argv or printed. Tamper is checked
in both directions.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

from nexusq import SignatureAlgorithm, SigningKeyPair, VerifyingKey

MESSAGE = b"signature-interop-message"


def run_helper(helper, mode, algorithm, directory):
    result = subprocess.run(
        [str(helper), mode, algorithm.value, str(directory)],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"signature_interop helper failed: mode={mode} "
            f"algorithm={algorithm.value} exit={result.returncode}"
        )


def python_to_rust(helper, algorithm):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        with SigningKeyPair.generate(algorithm) as pair:
            (directory / "pk.bin").write_bytes(pair.public_key)
            (directory / "sig.bin").write_bytes(pair.sign(MESSAGE))
        try:
            run_helper(helper, "verify", algorithm, directory)
        except AssertionError as exc:
            raise AssertionError(
                f"python_to_rust failed: algorithm={algorithm.value}"
            ) from exc


def rust_to_python(helper, algorithm):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        run_helper(helper, "fixture-sign", algorithm, directory)
        public_key = (directory / "pk.bin").read_bytes()
        signature = (directory / "sig.bin").read_bytes()
        verifying = VerifyingKey(algorithm, public_key)
        try:
            verifying.verify(MESSAGE, signature)
        except Exception as exc:
            # Name the algorithm and direction only; never print
            # key or signature material.
            raise AssertionError(
                f"rust_to_python verify failed: algorithm={algorithm.value}"
            ) from exc
        assert verifying.is_valid(MESSAGE, signature), (
            f"rust_to_python is_valid false: algorithm={algorithm.value}"
        )
        bad = bytearray(signature)
        bad[0] ^= 0x01
        assert not verifying.is_valid(MESSAGE, bytes(bad)), (
            f"rust_to_python tamper accepted: algorithm={algorithm.value}"
        )


def main(argv):
    if len(argv) != 2:
        raise SystemExit("usage: signature_interop.py <helper-path>")
    helper = Path(argv[1])
    if not helper.is_file():
        raise SystemExit("signature_interop helper binary not found")
    for algorithm in SignatureAlgorithm:
        python_to_rust(helper, algorithm)
        rust_to_python(helper, algorithm)
    print("signature Rust<->Python interop ok")


if __name__ == "__main__":
    main(sys.argv)
