"""Phase 3.1 (#340) KEM handle canaries and behaviour checks.

Run against the installed wheel in a clean venv. These checks
prove non-exposure through repr/str/exceptions/tracebacks and
the documented handle semantics; they are not proof of physical
zeroization, and no seed or raw secret is available to compare.
"""

import base64
import copy
import pickle
import traceback
import weakref

import nexusq
from nexusq import (
    AeadError,
    ClosedError,
    DerivedKey,
    InvalidArgumentError,
    KemAlgorithm,
    KemError,
    KemKeyPair,
    KemPublicKey,
    NexusQError,
    SharedSecret,
)

CANARY = "canary-plaintext-340-do-not-leak"
CONTEXT = b"kem-canaries-context"
INFO = b"kem-canaries-info"
AAD = b"kem-canaries-aad"
PLAINTEXT = CANARY.encode()
MAX_16_MIB = 16 * 1024 * 1024

PUBLIC_KEY_LENS = {
    KemAlgorithm.ML_KEM_512: 800,
    KemAlgorithm.ML_KEM_768: 1184,
    KemAlgorithm.X_WING: 1216,
    KemAlgorithm.HYBRID_ML_KEM_1024_X25519: 1600,
}
CIPHERTEXT_LENS = {
    KemAlgorithm.ML_KEM_512: 768,
    KemAlgorithm.ML_KEM_768: 1088,
    KemAlgorithm.X_WING: 1120,
    KemAlgorithm.HYBRID_ML_KEM_1024_X25519: 1600,
}
PURE_ML_KEM = (KemAlgorithm.ML_KEM_512, KemAlgorithm.ML_KEM_768)
NOT_COPYABLE = "this object cannot be copied or pickled"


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
    assert CANARY not in repr(exc), repr(exc)
    return exc


def expect_closed(func, *args, **kwargs):
    exc = expect(ClosedError, func, *args, **kwargs)
    assert exc.code == "closed", exc.code
    assert str(exc) == "handle is closed", str(exc)
    return exc


def expect_aead(func, *args, **kwargs):
    exc = expect(AeadError, func, *args, **kwargs)
    assert exc.code == "aead_error", exc.code
    assert str(exc) == "AEAD operation failed", str(exc)
    assert CANARY not in str(exc), str(exc)
    return exc


def derive(secret, context=CONTEXT, info=INFO, length=32):
    return secret.derive_key(context, info=info, length=length)


def flip(data, index):
    mutated = bytearray(data)
    mutated[index] ^= 0x01
    return bytes(mutated)


def assert_no_leak(obj, public_key):
    for text in (repr(obj), str(obj)):
        assert CANARY not in text, text
        assert public_key.hex() not in text, text
        encoded = base64.b64encode(public_key).decode()
        assert encoded not in text, text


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
    # Identity semantics, never material-based equality.
    assert obj == obj
    assert hash(obj) == object.__hash__(obj)
    ref = weakref.ref(obj)
    assert ref() is obj


# Exact algorithm values; X-Wing and the ML-KEM-1024 hybrid are
# distinct algorithms, not aliases.
assert [member.value for member in KemAlgorithm] == [
    "ml-kem-512",
    "ml-kem-768",
    "x-wing",
    "hybrid-ml-kem-1024-x25519",
]
assert KemAlgorithm.X_WING is not KemAlgorithm.HYBRID_ML_KEM_1024_X25519

fingerprints = {}
for algorithm in KemAlgorithm:
    with KemKeyPair.generate(algorithm) as key_pair:
        assert isinstance(key_pair, KemKeyPair)
        assert key_pair.algorithm is algorithm
        assert key_pair.closed is False
        expected_repr = (
            f"<KemKeyPair algorithm={algorithm.value} closed=False>"
        )
        assert repr(key_pair) == expected_repr, repr(key_pair)
        assert str(key_pair) == expected_repr

        public_key = key_pair.public_key
        assert type(public_key) is bytes
        assert len(public_key) == PUBLIC_KEY_LENS[algorithm]
        # A fresh copy on every access, never a shared view.
        assert key_pair.public_key == public_key
        assert key_pair.public_key is not key_pair.public_key
        assert_no_leak(key_pair, public_key)
        assert_immutable_and_uncopyable(key_pair)
        for forbidden in (
            "secret_key",
            "private_key",
            "seed",
            "to_bytes",
            "encapsulate",
        ):
            assert not hasattr(key_pair, forbidden), forbidden

        public = KemPublicKey(algorithm, public_key)
        assert public.algorithm is algorithm
        assert repr(public) == f"<KemPublicKey algorithm={algorithm.value}>"
        assert public.to_bytes() == public_key
        assert public.to_bytes() is not public.to_bytes()
        fingerprint = public.fingerprint()
        assert type(fingerprint) is bytes
        assert len(fingerprint) == 32
        assert public.fingerprint() == fingerprint
        assert public.fingerprint() is not public.fingerprint()
        fingerprints[algorithm] = fingerprint
        assert_immutable_and_uncopyable(public)
        assert not hasattr(public, "decapsulate")
        assert not hasattr(public, "close")

        # Same public bytes reconstruct an equal-by-value encoding
        # but a distinct object: identity equality only.
        rebuilt = KemPublicKey(algorithm, public.to_bytes())
        assert rebuilt is not public
        assert rebuilt != public
        assert rebuilt.fingerprint() == fingerprint
        assert len({public, rebuilt}) == 2

        ciphertext, encapsulator_secret = public.encapsulate()
        assert type(ciphertext) is bytes
        assert len(ciphertext) == CIPHERTEXT_LENS[algorithm]
        assert isinstance(encapsulator_secret, SharedSecret)
        assert repr(encapsulator_secret) == "<SharedSecret closed=False>"
        assert_no_leak(encapsulator_secret, public_key)
        assert_immutable_and_uncopyable(encapsulator_secret)
        for forbidden in ("seal", "open", "to_bytes", "fingerprint"):
            assert not hasattr(encapsulator_secret, forbidden), forbidden

        decapsulator_secret = key_pair.decapsulate(ciphertext)
        assert isinstance(decapsulator_secret, SharedSecret)
        assert decapsulator_secret is not encapsulator_secret
        assert decapsulator_secret != encapsulator_secret

        with derive(encapsulator_secret) as enc_key:
            assert isinstance(enc_key, DerivedKey)
            assert enc_key.length == 32
            assert enc_key.closed is False
            assert repr(enc_key) == "<DerivedKey length=32 closed=False>"
            assert_no_leak(enc_key, public_key)
            assert_immutable_and_uncopyable(enc_key)
            for forbidden in ("derive_key", "to_bytes", "fingerprint"):
                assert not hasattr(enc_key, forbidden), forbidden
            sealed = enc_key.seal(PLAINTEXT, aad=AAD)
            assert type(sealed) is bytes
            assert sealed[0] == 0x01
            assert len(sealed) == len(PLAINTEXT) + 29
            assert CANARY.encode() not in sealed
            # Random nonce in Rust: sealing twice differs.
            assert enc_key.seal(PLAINTEXT, aad=AAD) != sealed
            assert enc_key.open(sealed, aad=AAD) == PLAINTEXT
            assert enc_key.open(enc_key.seal(b"")) == b""

            with derive(decapsulator_secret) as dec_key:
                # Cross-handle equality is proven by AEAD, never
                # by comparing raw secret material.
                assert dec_key.open(sealed, aad=AAD) == PLAINTEXT
                reverse = dec_key.seal(PLAINTEXT, aad=AAD)
                assert enc_key.open(reverse, aad=AAD) == PLAINTEXT

                # Altered ciphertext, first byte (ML-KEM part in
                # every algorithm): implicit rejection yields a
                # different secret instead of an error, and the
                # mismatch surfaces at AEAD open. This is asserted
                # for the ML-KEM component only; hybrid behaviour
                # for other components is not generalized.
                altered_secret = key_pair.decapsulate(flip(ciphertext, 0))
                with derive(altered_secret) as altered_key:
                    expect_aead(altered_key.open, sealed, aad=AAD)
                altered_secret.close()
                if algorithm in PURE_ML_KEM:
                    tail_secret = key_pair.decapsulate(
                        flip(ciphertext, len(ciphertext) - 1)
                    )
                    with derive(tail_secret) as tail_key:
                        expect_aead(tail_key.open, sealed, aad=AAD)
                    tail_secret.close()
                else:
                    # The X25519 component may reject some altered
                    # inputs; either a typed KemError or a
                    # different secret is acceptable, never the
                    # original secret.
                    try:
                        tail_secret = key_pair.decapsulate(
                            flip(ciphertext, len(ciphertext) - 1)
                        )
                    except KemError as exc:
                        assert exc.code == "kem_error", exc.code
                    else:
                        with derive(tail_secret) as tail_key:
                            expect_aead(tail_key.open, sealed, aad=AAD)
                        tail_secret.close()

                # A different key pair decapsulating the same
                # ciphertext derives a key that cannot open it.
                with KemKeyPair.generate(algorithm) as other_pair:
                    assert other_pair.public_key != public_key
                    other_public = KemPublicKey(
                        algorithm,
                        other_pair.public_key,
                    )
                    assert other_public.fingerprint() != fingerprint
                    foreign_secret = other_pair.decapsulate(ciphertext)
                    with derive(foreign_secret) as foreign_key:
                        expect_aead(foreign_key.open, sealed, aad=AAD)
                    foreign_secret.close()

        encapsulator_secret.close()
        decapsulator_secret.close()
    assert key_pair.closed is True
    expected_closed = f"<KemKeyPair algorithm={algorithm.value} closed=True>"
    assert repr(key_pair) == expected_closed, repr(key_pair)
    # Only algorithm/closed survive close; every other
    # operation raises ClosedError, which also takes precedence
    # over argument validation.
    assert key_pair.algorithm is algorithm
    key_pair.close()
    expect_closed(lambda: key_pair.public_key)
    expect_closed(key_pair.decapsulate, ciphertext)
    expect_closed(key_pair.decapsulate, b"not a ciphertext")
    expect_closed(key_pair.__enter__)

assert len(set(fingerprints.values())) == len(KemAlgorithm)

# Strict enum validation: a plain str is rejected even when it
# equals a member value, as are other lookalikes.
for bad_algorithm in [
    "ml-kem-768",
    str(KemAlgorithm.ML_KEM_768),
    b"ml-kem-768",
    None,
    768,
    ["ml-kem-768"],
]:
    expect_invalid(KemKeyPair.generate, bad_algorithm)

with KemKeyPair.generate(KemAlgorithm.ML_KEM_768) as key_pair:
    public_key = key_pair.public_key
    for bad_algorithm in ["ml-kem-768", None, 768]:
        expect_invalid(KemPublicKey, bad_algorithm, public_key)

    # Exact-bytes and exact-length public-key validation. This
    # checks encoding acceptance only; it asserts nothing about
    # cryptographic validity of arbitrary accepted bytes.
    for bad_key in [
        public_key[:-1],
        public_key + b"\x00",
        b"",
        bytearray(public_key),
        memoryview(public_key),
        BytesSubclass(public_key),
        public_key.hex(),
        None,
    ]:
        expect_invalid(KemPublicKey, KemAlgorithm.ML_KEM_768, bad_key)
    # A key for one algorithm is the wrong length for another.
    expect_invalid(KemPublicKey, KemAlgorithm.ML_KEM_512, public_key)
    expect_invalid(
        KemPublicKey, KemAlgorithm.HYBRID_ML_KEM_1024_X25519, public_key
    )

    public = KemPublicKey(KemAlgorithm.ML_KEM_768, public_key)
    ciphertext, secret = public.encapsulate()
    for bad_ciphertext in [
        ciphertext[:-1],
        ciphertext + b"\x00",
        b"",
        bytearray(ciphertext),
        memoryview(ciphertext),
        BytesSubclass(ciphertext),
        ciphertext.hex(),
        None,
    ]:
        expect_invalid(key_pair.decapsulate, bad_ciphertext)

    # derive_key argument validation and separation.
    for bad_context in [b"", CANARY, bytearray(CONTEXT), memoryview(CONTEXT)]:
        expect_invalid(secret.derive_key, bad_context)
    expect_invalid(secret.derive_key, BytesSubclass(CONTEXT))
    expect_invalid(secret.derive_key, b"x" * 1025)
    expect_invalid(secret.derive_key, CONTEXT, info=b"x" * 1025)
    expect_invalid(secret.derive_key, CONTEXT, info=CANARY)
    expect_invalid(secret.derive_key, CONTEXT, info=bytearray(INFO))
    for bad_length in [15, 65, 0, -32, True, 32.0, "32", None]:
        expect_invalid(secret.derive_key, CONTEXT, length=bad_length)
    with secret.derive_key(b"x" * 1024, info=b"y" * 1024) as boundary_key:
        assert boundary_key.length == 32
    for length in (16, 31, 33, 64):
        with derive(secret, length=length) as derived:
            assert derived.length == length
            assert repr(derived) == f"<DerivedKey length={length} closed=False>"
            # Only 32-byte derived keys seal and open.
            expect_invalid(derived.seal, PLAINTEXT)
            expect_invalid(derived.open, b"\x01" + bytes(28))

    with derive(secret) as key:
        sealed = key.seal(PLAINTEXT, aad=AAD)
        # Context and info both separate the derived key.
        with derive(secret, context=b"other-context") as other_key:
            expect_aead(other_key.open, sealed, aad=AAD)
        with derive(secret, info=b"other-info") as other_key:
            expect_aead(other_key.open, sealed, aad=AAD)
        with derive(secret, info=b"") as other_key:
            expect_aead(other_key.open, sealed, aad=AAD)

        # AEAD tampering is indistinguishable: version, nonce,
        # ciphertext and tag, wrong AAD, truncation, emptiness.
        tampered = [
            flip(sealed, 0),
            flip(sealed, 1),
            flip(sealed, 13),
            flip(sealed, len(sealed) - 1),
            sealed[:-1],
            sealed[:20],
            b"",
            b"\x02" + sealed[1:],
        ]
        messages = set()
        for candidate in tampered:
            exc = expect_aead(key.open, candidate, aad=AAD)
            messages.add(str(exc))
            rendered = "".join(
                traceback.format_exception(
                    type(exc),
                    exc,
                    exc.__traceback__,
                )
            )
            assert CANARY not in rendered, rendered
        exc = expect_aead(key.open, sealed, aad=b"wrong-aad")
        messages.add(str(exc))
        exc = expect_aead(key.open, sealed)
        messages.add(str(exc))
        assert messages == {"AEAD operation failed"}, messages

        # Exact-bytes and size limits for seal/open.
        for bad_plaintext in [CANARY, bytearray(PLAINTEXT), None]:
            expect_invalid(key.seal, bad_plaintext)
        expect_invalid(key.seal, BytesSubclass(PLAINTEXT))
        expect_invalid(key.seal, memoryview(PLAINTEXT))
        expect_invalid(key.seal, PLAINTEXT, aad=CANARY)
        expect_invalid(key.seal, PLAINTEXT, aad=bytearray(AAD))
        expect_invalid(key.seal, PLAINTEXT, aad=b"x" * 8193)
        expect_invalid(key.open, bytearray(sealed), aad=AAD)
        expect_invalid(key.open, sealed.hex(), aad=AAD)
        expect_invalid(key.open, sealed, aad=b"x" * 8193)
        expect_invalid(key.seal, bytes(MAX_16_MIB + 1))
        # Sealed cap is max plaintext plus 29-byte overhead: at
        # the cap the value reaches AEAD (and fails there), past
        # it the argument is rejected.
        expect_aead(key.open, bytes(MAX_16_MIB + 29))
        expect_invalid(key.open, bytes(MAX_16_MIB + 30))
        # Boundary AAD size and a larger plaintext round-trip.
        big_aad = b"a" * 8192
        big_plaintext = bytes(range(256)) * 4096
        big_sealed = key.seal(big_plaintext, aad=big_aad)
        assert key.open(big_sealed, aad=big_aad) == big_plaintext

    # Close semantics for SharedSecret and DerivedKey, including
    # context managers closing when the block raises.
    derived = derive(secret)
    derived.close()
    derived.close()
    assert derived.closed is True
    expect_closed(lambda: derived.length)
    assert repr(derived) == "<DerivedKey length=32 closed=True>"
    expect_closed(derived.seal, PLAINTEXT)
    expect_closed(derived.seal, CANARY)
    expect_closed(derived.open, sealed, aad=AAD)
    expect_closed(derived.__enter__)

    try:
        with derive(secret) as scoped_key:
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert scoped_key.closed is True

    secret.close()
    secret.close()
    assert secret.closed is True
    assert repr(secret) == "<SharedSecret closed=True>"
    expect_closed(secret.derive_key, CONTEXT)
    expect_closed(secret.derive_key, CANARY)
    expect_closed(secret.__enter__)

try:
    with KemKeyPair.generate(KemAlgorithm.ML_KEM_512) as scoped_pair:
        raise RuntimeError("boom")
except RuntimeError:
    pass
assert scoped_pair.closed is True

# No public constructor accepts material or a forged handle.
for cls in (KemKeyPair, SharedSecret, DerivedKey):
    exc = expect(TypeError, cls)
    assert str(exc) == "this handle cannot be constructed directly"
    exc = expect(TypeError, cls, b"secret-material")
    assert CANARY not in str(exc)
    exc = expect(TypeError, cls, object(), object())
    assert str(exc) == "this handle cannot be constructed directly"

# New exception codes are fixed per class and read-only, exactly
# like the pre-existing ones.
for cls, code in [
    (ClosedError, "closed"),
    (KemError, "kem_error"),
    (AeadError, "aead_error"),
]:
    exc = cls("message")
    assert isinstance(exc, NexusQError)
    assert exc.code == code, (cls, exc.code)
    expect(TypeError, cls, "message", code="overwritten")
    expect(AttributeError, setattr, exc, "code", "overwritten")
    assert exc.code == code, (cls, exc.code)

# Classification depends on the explicit internal category, not
# the message text: reworded native errors (even carrying the
# canary) map to the same public type, code and fixed message.
for category, cls, code, message in [
    (
        "invalid_argument",
        InvalidArgumentError,
        "invalid_argument",
        "invalid argument",
    ),
    ("closed", ClosedError, "closed", "handle is closed"),
    ("kem_error", KemError, "kem_error", "KEM operation failed"),
    ("aead_error", AeadError, "aead_error", "AEAD operation failed"),
]:
    for native_type in (TypeError, ValueError):
        native = native_type(category, "reworded text " + CANARY)
        translated = nexusq._translate_native_error(native)
        assert isinstance(translated, cls), (category, translated)
        assert translated.code == code, (category, translated.code)
        assert str(translated) == message, str(translated)
        assert CANARY not in str(translated), str(translated)

print("KEM handle canaries ok")
