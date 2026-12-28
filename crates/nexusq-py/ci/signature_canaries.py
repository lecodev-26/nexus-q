"""Phase 3.2 (#341) signature handle canaries and behaviour.

Run against the installed wheel in a clean venv. No seed or
private key is available to compare; these checks prove
non-exposure through repr/str/exceptions and documented handle
semantics, not physical zeroization.
"""

import base64
import copy
import pickle
import weakref

import nexusq
from nexusq import (
    ClosedError,
    InvalidArgumentError,
    SignatureAlgorithm,
    SignatureVerificationError,
    SigningKeyPair,
    VerifyingKey,
)

CANARY = "canary-message-341-do-not-leak"
MESSAGE = CANARY.encode()
MAX_16_MIB = 16 * 1024 * 1024
NOT_COPYABLE = "this object cannot be copied or pickled"

PUBLIC_KEY_LENS = {
    SignatureAlgorithm.ML_DSA_44: 1312,
    SignatureAlgorithm.ML_DSA_65: 1952,
    SignatureAlgorithm.ML_DSA_87: 2592,
    SignatureAlgorithm.SLH_DSA_SHAKE_128F: 32,
    SignatureAlgorithm.ED25519: 32,
}
SIGNATURE_LENS = {
    SignatureAlgorithm.ML_DSA_44: 2420,
    SignatureAlgorithm.ML_DSA_65: 3309,
    SignatureAlgorithm.ML_DSA_87: 4627,
    SignatureAlgorithm.SLH_DSA_SHAKE_128F: 17088,
    SignatureAlgorithm.ED25519: 64,
}


class BytesSubclass(bytes):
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


def flip(data, index):
    mutated = bytearray(data)
    mutated[index] ^= 0x01
    return bytes(mutated)


def assert_no_leak(obj, public_key):
    for text in (repr(obj), str(obj)):
        assert CANARY not in text, text
        assert public_key.hex() not in text, text
        assert base64.b64encode(public_key).decode() not in text, text


def assert_immutable_and_uncopyable(obj):
    assert not hasattr(obj, "__dict__"), type(obj)
    for name, value in [("_inner", object()), ("algorithm", None), ("new", 1)]:
        expect(AttributeError, setattr, obj, name, value)
        expect(AttributeError, delattr, obj, name)
    attempts = [
        lambda: copy.copy(obj),
        lambda: copy.deepcopy(obj),
        lambda: pickle.dumps(obj),
        lambda: obj.__reduce__(),
        lambda: obj.__reduce_ex__(4),
        lambda: obj.__getstate__(),
    ]
    for attempt in attempts:
        exc = expect(TypeError, attempt)
        assert str(exc) == NOT_COPYABLE, str(exc)
    assert weakref.ref(obj)() is obj


def check_algorithm(algorithm):
    with SigningKeyPair.generate(algorithm) as pair:
        assert pair.algorithm is algorithm
        assert not pair.closed
        public_key = pair.public_key
        assert len(public_key) == PUBLIC_KEY_LENS[algorithm], algorithm
        assert pair.public_key == public_key
        assert pair.public_key is not public_key
        signature = pair.sign(MESSAGE)
        assert len(signature) == SIGNATURE_LENS[algorithm], algorithm
        assert_no_leak(pair, public_key)
        assert_immutable_and_uncopyable(pair)

        verifying = VerifyingKey(algorithm, public_key)
        assert verifying.algorithm is algorithm
        assert verifying.to_bytes() == public_key
        assert verifying.to_bytes() is not public_key
        verifying.verify(MESSAGE, signature)
        assert verifying.is_valid(MESSAGE, signature)
        fingerprint = verifying.fingerprint()
        assert len(fingerprint) == 32
        assert verifying.fingerprint() == fingerprint
        assert_no_leak(verifying, public_key)
        assert_immutable_and_uncopyable(verifying)

        # Tamper: message and signature both rejected, is_valid
        # False only for correct-length invalid signatures.
        for bad_message, bad_signature in [
            (flip(MESSAGE, 0), signature),
            (MESSAGE, flip(signature, 0)),
            (MESSAGE, flip(signature, len(signature) - 1)),
        ]:
            exc = expect(
                SignatureVerificationError,
                verifying.verify,
                bad_message,
                bad_signature,
            )
            assert exc.code == "signature_verification_failed", exc.code
            assert CANARY not in str(exc), str(exc)
            assert not verifying.is_valid(bad_message, bad_signature)

        # Wrong key of same algorithm rejected.
        with SigningKeyPair.generate(algorithm) as other:
            other_verifying = VerifyingKey(algorithm, other.public_key)
            assert not other_verifying.is_valid(MESSAGE, signature)
            assert other_verifying.fingerprint() != fingerprint

        # Invalid arguments: types, lengths, enum strictness.
        expect_invalid(SigningKeyPair.generate, algorithm.value)
        expect_invalid(VerifyingKey, algorithm.value, public_key)
        expect_invalid(VerifyingKey, algorithm, public_key[:-1])
        expect_invalid(VerifyingKey, algorithm, BytesSubclass(public_key))
        expect_invalid(pair.sign, CANARY)
        expect_invalid(pair.sign, bytearray(MESSAGE))
        expect_invalid(pair.sign, b"x" * (MAX_16_MIB + 1))
        expect_invalid(verifying.verify, MESSAGE, signature[:-1])
        expect_invalid(verifying.is_valid, MESSAGE, signature[:-1])
        expect_invalid(verifying.verify, CANARY, signature)

    # Closed semantics.
    assert pair.closed
    pair.close()
    exc = expect(ClosedError, pair.sign, MESSAGE)
    assert exc.code == "closed", exc.code
    expect(ClosedError, lambda: pair.public_key)
    assert CANARY not in repr(pair), repr(pair)


def main():
    for algorithm in SignatureAlgorithm:
        check_algorithm(algorithm)
    # Cross-algorithm: SLH-DSA and Ed25519 share pk length 32;
    # a signature under one must not verify as the other, and
    # fingerprints are domain-separated by algorithm.
    with SigningKeyPair.generate(SignatureAlgorithm.ED25519) as pair:
        signature = pair.sign(MESSAGE)
        slh_key = VerifyingKey(
            SignatureAlgorithm.SLH_DSA_SHAKE_128F, pair.public_key
        )
        ed_key = VerifyingKey(SignatureAlgorithm.ED25519, pair.public_key)
        assert slh_key.fingerprint() != ed_key.fingerprint()
        expect_invalid(slh_key.verify, MESSAGE, signature)
    assert "SigningKeyPair" in nexusq.__all__
    assert "VerifyingKey" in nexusq.__all__
    print("signature canaries ok")


if __name__ == "__main__":
    main()
