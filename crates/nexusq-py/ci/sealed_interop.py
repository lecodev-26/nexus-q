"""Phase 3.3 (#342) Sealed v1 interop: Python<->Rust and
Python<->@nexusq/wasm (committed package, via Node).

Usage: ``sealed_interop.py <path-to-sealed_interop-helper>``

Both directions in both pairings, plus wrong-context and
tamper rejection in both directions. Only public keys and
Sealed artifacts cross through files / hex lines; no seed,
private key or symmetric key is written, passed or printed.
Temporary directories are deleted afterwards.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from nexusq import (
    KemAlgorithm,
    KemKeyPair,
    KemPublicKey,
    SealedError,
    sealed_open,
    sealed_seal,
)

CONTEXT = "sealed-interop-context"
PLAINTEXT = b"sealed-interop-plaintext"
HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
WASM_JS = REPO_ROOT / "site" / "playground" / "pkg" / "nexusq_wasm.js"
WASM_HELPER = HERE / "sealed_wasm_interop.mjs"


def run_helper(helper, mode, directory):
    result = subprocess.run(
        [str(helper), mode, str(directory)],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"sealed_interop helper failed: mode={mode} exit={result.returncode}"
        )


def rust_interop(helper):
    # Python seals -> Rust opens (fixture recipient in Rust).
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        run_helper(helper, "fixture-pk", directory)
        public_key = (directory / "pk.bin").read_bytes()
        recipient = KemPublicKey(KemAlgorithm.X_WING, public_key)
        artifact = sealed_seal(recipient, CONTEXT, PLAINTEXT)
        (directory / "artifact.bin").write_bytes(artifact)
        # Helper asserts plaintext, wrong-context and tamper.
        run_helper(helper, "fixture-open", directory)
    # Rust seals -> Python opens.
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        with KemKeyPair.generate(KemAlgorithm.X_WING) as pair:
            (directory / "pk.bin").write_bytes(pair.public_key)
            run_helper(helper, "seal-to-pk", directory)
            artifact = (directory / "artifact.bin").read_bytes()
            assert sealed_open(pair, CONTEXT, artifact) == PLAINTEXT
            for bad_context, bad_artifact in [
                ("wrong-context", artifact),
                (CONTEXT, artifact[:-1] + bytes([artifact[-1] ^ 0x01])),
            ]:
                try:
                    sealed_open(pair, bad_context, bad_artifact)
                except SealedError as exc:
                    assert exc.code == "open_failed", exc.code
                else:
                    raise AssertionError("rust_to_python bad artifact accepted")


class WasmHelper:
    def __init__(self):
        node = shutil.which("node")
        if node is None:
            raise AssertionError("node not found for WASM interop")
        if not WASM_JS.is_file():
            raise AssertionError("committed WASM package not found")
        self.process = subprocess.Popen(
            [node, str(WASM_HELPER), str(WASM_JS)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    def command(self, line):
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        response = self.process.stdout.readline().strip()
        if not response:
            raise AssertionError(f"WASM helper died on: {line.split()[0]}")
        return response

    def close(self):
        try:
            self.command("quit")
        except Exception:
            pass
        self.process.wait(timeout=30)


def wasm_interop():
    helper = WasmHelper()
    try:
        # WASM generates recipient; Python seals; WASM opens.
        response = helper.command("generate")
        status, _, pk_hex = response.partition(" ")
        assert status == "pk", response
        recipient = KemPublicKey(KemAlgorithm.X_WING, bytes.fromhex(pk_hex))
        artifact = sealed_seal(recipient, CONTEXT, PLAINTEXT)
        response = helper.command(f"open {CONTEXT} {artifact.hex()}")
        assert response == f"ok {PLAINTEXT.hex()}", "wasm open mismatch"
        # Wrong context and tamper rejected by WASM.
        assert helper.command(f"open wrong-context {artifact.hex()}") == "err"
        bad = artifact[:-1] + bytes([artifact[-1] ^ 0x01])
        assert helper.command(f"open {CONTEXT} {bad.hex()}") == "err"

        # Python generates recipient; WASM seals; Python opens.
        with KemKeyPair.generate(KemAlgorithm.X_WING) as pair:
            response = helper.command(
                f"seal {CONTEXT} {pair.public_key.hex()} {PLAINTEXT.hex()}"
            )
            status, _, artifact_hex = response.partition(" ")
            assert status == "ok", "wasm seal failed"
            artifact = bytes.fromhex(artifact_hex)
            assert sealed_open(pair, CONTEXT, artifact) == PLAINTEXT
            for bad_context, bad_artifact in [
                ("wrong-context", artifact),
                (CONTEXT, artifact[:-1] + bytes([artifact[-1] ^ 0x01])),
            ]:
                try:
                    sealed_open(pair, bad_context, bad_artifact)
                except SealedError as exc:
                    assert exc.code == "open_failed", exc.code
                else:
                    raise AssertionError("wasm_to_python bad artifact accepted")
    finally:
        helper.close()


def main(argv):
    if len(argv) != 2:
        raise SystemExit("usage: sealed_interop.py <helper-path>")
    helper = Path(argv[1])
    if not helper.is_file():
        raise SystemExit("sealed_interop helper binary not found")
    rust_interop(helper)
    wasm_interop()
    print("sealed Rust+WASM interop ok")


if __name__ == "__main__":
    main(sys.argv)
