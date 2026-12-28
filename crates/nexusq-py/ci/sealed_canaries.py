"""Phase 3.3 (#342) Sealed v1 + symmetric AEAD canaries.

Run against the installed wheel in a clean venv. No seed,
private key or symmetric key is available to compare; these
checks prove non-exposure through repr/str/exceptions and
documented fail-closed semantics, not physical zeroization.
"""

import copy
import pickle
import weakref

import nexusq
from nexusq import (
    AeadError,
    ClosedError,
    InvalidArgumentError,
    KemAlgorithm,
    KemKeyPair,
    KemPublicKey,
    SealedError,
    SymmetricAlgorithm,
    SymmetricKey,
    sealed_open,
    sealed_seal,
)

CANARY = "canary-plaintext-342-do-not-leak"
PLAINTEXT = CANARY.encode()
CONTEXT = "ctx-342"
MAX_16_MIB = 16 * 1024 * 1024
MAX_ARTIFACT = 16_779_397
NOT_COPYABLE = "this object cannot be copied or pickled"


class BytesSubclass(bytes):
    pass


class StrSubclass(str):
    pass


def expect(error_type, func, *args, **kwargs):
    try:
        func(*args, **kwargs)
    except error_type as exc:
        return exc
    raise AssertionError(f"expected {error_type.__name__} from {func!r}")


def expect_invalid(func, *args, **kwargs):
    exc = expect(InvalidArgumentError, func, *args, **kwargs)
    assert exc.code == "invalid_argument", exc.code
    assert CANARY not in str(exc), str(exc)
    return exc


def expect_sealed(code, func, *args, **kwargs):
    exc = expect(SealedError, func, *args, **kwargs)
    assert exc.code == code, (exc.code, code)
    assert CANARY not in str(exc), str(exc)
    return exc


def flip(data, index):
    mutated = bytearray(data)
    mutated[index] ^= 0x01
    return bytes(mutated)


def check_sealed():
    with KemKeyPair.generate(KemAlgorithm.X_WING) as pair:
        recipient = KemPublicKey(KemAlgorithm.X_WING, pair.public_key)
        artifact = sealed_seal(recipient, CONTEXT, PLAINTEXT)
        # Frozen core layout (test assertion only, not API):
        # NQSL || 0x01 || suite 0x0001 || ... || ctx || ct||tag.
        assert artifact[:4] == b"NQSL"
        assert artifact[4] == 1
        assert artifact[5:7] == b"\x00\x01"
        assert len(artifact) == 1157 + len(CONTEXT) + len(PLAINTEXT)
        assert sealed_open(pair, CONTEXT, artifact) == PLAINTEXT
        # Fresh encapsulation/nonce: same input, new artifact.
        assert sealed_seal(recipient, CONTEXT, PLAINTEXT) != artifact
        # Empty plaintext and multibyte context at the byte cap.
        empty = sealed_seal(recipient, "á" * 512, b"")
        assert sealed_open(pair, "á" * 512, empty) == b""

        # open_failed is one identical generic error for wrong
        # context, wrong recipient and cryptographic tampering.
        header_len = 1141 + len(CONTEXT)
        failures = [
            expect_sealed("open_failed", sealed_open, pair, "wrong-ctx", artifact),
        ]
        with KemKeyPair.generate(KemAlgorithm.X_WING) as other:
            failures.append(
                expect_sealed("open_failed", sealed_open, other, CONTEXT, artifact)
            )
        for index in [100, 1130, 1145, header_len, len(artifact) - 1]:
            failures.append(
                expect_sealed(
                    "open_failed", sealed_open, pair, CONTEXT, flip(artifact, index)
                )
            )
        first = failures[0]
        for exc in failures[1:]:
            assert type(exc) is type(first)
            assert exc.code == first.code
            assert str(exc) == str(first)
            assert exc.args == first.args

        # Structural / unknown-suite keep distinct codes; not
        # every altered byte is promised to be open_failed.
        expect_sealed(
            "invalid_artifact", sealed_open, pair, CONTEXT, flip(artifact, 0)
        )
        expect_sealed(
            "invalid_artifact", sealed_open, pair, CONTEXT, flip(artifact, 4)
        )
        for suite in [b"\x00\x00", b"\x00\x02", b"\xff\xff"]:
            mutated = bytearray(artifact)
            mutated[5:7] = suite
            expect_sealed(
                "unsupported_suite", sealed_open, pair, CONTEXT, bytes(mutated)
            )
        expect_sealed("invalid_artifact", sealed_open, pair, CONTEXT, artifact[:100])
        expect_sealed(
            "invalid_artifact", sealed_open, pair, CONTEXT, artifact[: header_len + 8]
        )
        expect_sealed("invalid_artifact", sealed_open, pair, CONTEXT, b"")

        # Caller-input failures are InvalidArgumentError.
        for bad_context in ["", "á" * 513, "a\x00b", "\ufeffctx", b"ctx", None]:
            expect_invalid(sealed_seal, recipient, bad_context, PLAINTEXT)
            expect_invalid(sealed_open, pair, bad_context, artifact)
        expect_invalid(sealed_seal, recipient, StrSubclass(CONTEXT), PLAINTEXT)
        expect_invalid(sealed_seal, recipient, CONTEXT, CANARY)
        expect_invalid(sealed_seal, recipient, CONTEXT, bytearray(PLAINTEXT))
        expect_invalid(sealed_seal, recipient, CONTEXT, BytesSubclass(PLAINTEXT))
        expect_invalid(sealed_seal, recipient, CONTEXT, b"x" * (MAX_16_MIB + 1))
        expect_invalid(sealed_open, pair, CONTEXT, bytearray(artifact))
        expect_invalid(sealed_open, pair, CONTEXT, b"x" * (MAX_ARTIFACT + 1))
        expect_invalid(sealed_seal, pair, CONTEXT, PLAINTEXT)
        expect_invalid(sealed_open, recipient, CONTEXT, artifact)
        expect_invalid(sealed_seal, "recipient", CONTEXT, PLAINTEXT)

        # Non-X-Wing recipients rejected in both directions.
        for algorithm in [
            KemAlgorithm.ML_KEM_768,
            KemAlgorithm.HYBRID_ML_KEM_1024_X25519,
        ]:
            with KemKeyPair.generate(algorithm) as wrong_pair:
                wrong_public = KemPublicKey(algorithm, wrong_pair.public_key)
                expect_invalid(sealed_seal, wrong_public, CONTEXT, PLAINTEXT)
                expect_invalid(sealed_open, wrong_pair, CONTEXT, artifact)

    # Closed recipient.
    exc = expect(ClosedError, sealed_open, pair, CONTEXT, artifact)
    assert exc.code == "closed", exc.code

    # 16 MiB boundary roundtrip once.
    with KemKeyPair.generate(KemAlgorithm.X_WING) as pair:
        recipient = KemPublicKey(KemAlgorithm.X_WING, pair.public_key)
        big = b"y" * MAX_16_MIB
        artifact = sealed_seal(recipient, CONTEXT, big)
        assert len(artifact) == 1157 + len(CONTEXT) + MAX_16_MIB
        assert sealed_open(pair, CONTEXT, artifact) == big


def check_symmetric_algorithm(algorithm, alg_id):
    with SymmetricKey.generate(algorithm) as key:
        assert key.algorithm is algorithm
        assert not key.closed
        sealed = key.seal(PLAINTEXT, b"aad-342")
        assert len(sealed) == len(PLAINTEXT) + 30
        assert sealed[0] == 0x01
        assert sealed[1] == alg_id
        assert key.open(sealed, b"aad-342") == PLAINTEXT
        assert key.seal(PLAINTEXT, b"aad-342") != sealed
        assert key.open(key.seal(b"")) == b""
        for text in (repr(key), str(key)):
            assert CANARY not in text, text
            assert sealed.hex() not in text, text
        assert not hasattr(key, "__dict__")
        for name, value in [("_inner", object()), ("algorithm", None), ("new", 1)]:
            expect(AttributeError, setattr, key, name, value)
            expect(AttributeError, delattr, key, name)
        for attempt in [
            lambda: copy.copy(key),
            lambda: copy.deepcopy(key),
            lambda: pickle.dumps(key),
            lambda: key.__reduce__(),
            lambda: key.__reduce_ex__(4),
            lambda: key.__getstate__(),
        ]:
            exc = expect(TypeError, attempt)
            assert str(exc) == NOT_COPYABLE, str(exc)
        assert weakref.ref(key)() is key

        # Every opening failure is the same generic AeadError.
        failures = [expect(AeadError, key.open, sealed, b"wrong-aad")]
        with SymmetricKey.generate(algorithm) as other:
            failures.append(expect(AeadError, other.open, sealed, b"aad-342"))
        for index in [0, 1, 2, 14, len(sealed) - 1]:
            failures.append(
                expect(AeadError, key.open, flip(sealed, index), b"aad-342")
            )
        failures.append(expect(AeadError, key.open, sealed[:20], b"aad-342"))
        for exc in failures:
            assert exc.code == "aead_error", exc.code
            assert str(exc) == str(failures[0])
            assert CANARY not in str(exc), str(exc)

        # Envelope of the other algorithm is rejected.
        other_algorithm = (
            SymmetricAlgorithm.CHACHA20_POLY1305
            if algorithm is SymmetricAlgorithm.AES_256_GCM
            else SymmetricAlgorithm.AES_256_GCM
        )
        with SymmetricKey.generate(other_algorithm) as other_key:
            expect(AeadError, other_key.open, sealed, b"aad-342")

        expect_invalid(SymmetricKey.generate, algorithm.value)
        expect_invalid(key.seal, CANARY)
        expect_invalid(key.seal, bytearray(PLAINTEXT))
        expect_invalid(key.seal, PLAINTEXT, b"a" * 8193)
        expect_invalid(key.seal, b"x" * (MAX_16_MIB + 1))
        expect_invalid(key.open, bytearray(sealed))
        expect_invalid(key.open, b"x" * (MAX_16_MIB + 31))

    assert key.closed
    key.close()
    exc = expect(ClosedError, key.seal, PLAINTEXT)
    assert exc.code == "closed", exc.code
    expect(ClosedError, key.open, sealed)
    assert key.algorithm is algorithm
    assert CANARY not in repr(key), repr(key)


def main():
    check_sealed()
    check_symmetric_algorithm(SymmetricAlgorithm.AES_256_GCM, 0x01)
    check_symmetric_algorithm(SymmetricAlgorithm.CHACHA20_POLY1305, 0x02)
    # No raw import/export surface.
    assert not hasattr(SymmetricKey, "from_bytes")
    assert not hasattr(SymmetricKey, "to_bytes")
    for name in ["sealed_seal", "sealed_open", "SymmetricAlgorithm", "SymmetricKey"]:
        assert name in nexusq.__all__, name
    print("sealed/symmetric canaries ok")


if __name__ == "__main__":
    main()
