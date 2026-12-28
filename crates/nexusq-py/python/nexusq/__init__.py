"""NEXUS-Q for Python.

Public API surface. The native boundary is the private
``nexusq._native`` module; this package controls exactly what is
exported. No cryptography is implemented in Python: operations
delegate to the Rust core.

Key encapsulation (Phase 3.1, issue #340) follows one chain::

    KemKeyPair / KemPublicKey
        -> SharedSecret          (opaque Rust-owned handle)
        -> DerivedKey            (HKDF-SHA256 in Rust)
        -> seal() / open()       (ChaCha20-Poly1305 in Rust)

No seed, private key, raw shared secret or derived-key material
ever crosses into Python, and there is no ``to_bytes()`` export
for secret material. Plaintext crosses only as the result of a
successful ``DerivedKey.open()``; once it does, CPython does not
guarantee zeroization of the returned ``bytes`` object, and no
total-zeroization claim is made for Python-side objects.

Limits enforced before any native call (and again in Rust):
``context`` 1..1024 bytes, ``info`` 0..1024 bytes, ``aad``
0..8192 bytes, plaintext at most 16 MiB (sealed values at
most 16 MiB plus the 29-byte envelope overhead), and
derived-key ``length`` 16..64. Byte arguments must be exactly
``bytes``; ``str``, ``bytearray``, ``memoryview`` and ``bytes``
subclasses are rejected. Algorithms must be ``KemAlgorithm``
members; a plain ``str`` is rejected even if it equals a member
value.

Signatures (Phase 3.2, issue #341): ``SigningKeyPair`` /
``VerifyingKey`` for ML-DSA-44/65/87, SLH-DSA-SHAKE-128f and
Ed25519. Signing context is empty and not exposed; RustCrypto
routes sign deterministically while native-backend ML-DSA-65
signing is hedged, so signatures need not be byte-identical
across backends, only verifiable. Messages are at most 16 MiB.
SLH-DSA signing is comparatively slow; no timing is promised.

Sealed v1 and symmetric AEAD (Phase 3.3, issue #342):
``sealed_seal`` / ``sealed_open`` reuse the Phase 3.1 X-Wing
handles and produce/open the frozen core artifact (NQSL v1,
suite 0x0001) with a mandatory public ``context``. Sealed v1
does not authenticate the sender: anyone who knows the
recipient public key can create a valid artifact. It is not
interchangeable with the ``DerivedKey`` envelope.
``SymmetricKey`` is a generate-only AES-256-GCM /
ChaCha20-Poly1305 handle with its own envelope, also not
interchangeable with ``DerivedKey``; there is no raw-key
import/export and no derivation from ``SharedSecret`` in this
phase.

Concurrency: the GIL is not released by these operations, and
handles are not guaranteed safe for ``close()`` racing an
operation on another thread. Serialize access to a handle.
"""

from enum import StrEnum
from types import TracebackType
from typing import Any, Final, Literal, NoReturn, Self, SupportsIndex, cast

import nexusq._native as _native

from .exceptions import (
    AeadError,
    ClosedError,
    InternalError,
    InvalidArgumentError,
    KemError,
    NexusQError,
    SealedError,
    SignatureError,
    SignatureVerificationError,
    VaultError,
)

# Version comes from the Rust crate (Cargo is the single source of
# truth in this phase); there is no second manual version here.
__version__: str = cast(str, _native.__version__)

# Explicit internal error categories raised by the native
# boundary as the first exception argument. Classification depends
# only on the category, never on the message text: rewording a
# native message cannot change the public exception type or code.
# Public messages are fixed here so nothing unsanitized crosses.
_ARGUMENT_ERROR_MESSAGES = {
    "invalid_password_type": "password must be str, bytes or bytearray",
    "invalid_password_encoding": "password str must be encodable as UTF-8",
    "invalid_path_type": "path must be str",
    "invalid_path_encoding": "path must be encodable as UTF-8",
    "invalid_label_type": "label must be str or None",
    "invalid_label_encoding": "label must be encodable as UTF-8",
}
# Category -> (public exception type, fixed sanitized message).
_CATEGORY_ERRORS: dict[str, tuple[type[NexusQError], str]] = {
    "invalid_argument": (InvalidArgumentError, "invalid argument"),
    "closed": (ClosedError, "handle is closed"),
    "kem_error": (KemError, "KEM operation failed"),
    "aead_error": (AeadError, "AEAD operation failed"),
    "signature_error": (SignatureError, "signature operation failed"),
    "signature_verification_failed": (
        SignatureVerificationError,
        "signature verification failed",
    ),
    "vault_error": (VaultError, "vault operation failed"),
}
# Sealed v1 categories -> (stable core code, fixed message).
# Structural/unknown-suite failures keep distinct codes; after
# structural validation every opening failure is the generic
# ``open_failed`` with one identical message.
_SEALED_CATEGORY_ERRORS: dict[str, tuple[str, str]] = {
    "sealed_unsupported_suite": ("unsupported_suite", "unsupported sealed suite"),
    "sealed_invalid_artifact": ("invalid_artifact", "invalid sealed artifact"),
    "sealed_open_failed": ("open_failed", "sealed opening failed"),
    "sealed_randomness_failed": ("randomness_failed", "sealed randomness failed"),
    "sealed_encryption_failed": ("encryption_failed", "sealed encryption failed"),
}

_MAX_CONTEXT_LEN: Final = 1024
_MAX_INFO_LEN: Final = 1024
_MAX_AAD_LEN: Final = 8192
_MAX_PLAINTEXT_LEN: Final = 16 * 1024 * 1024
# Sealed cap: max plaintext plus envelope overhead, so every
# value seal() can produce is a value open() accepts by size.
_MAX_SEALED_LEN: Final = 16 * 1024 * 1024 + 29
_MIN_DERIVED_KEY_LEN: Final = 16
_MAX_DERIVED_KEY_LEN: Final = 64
_AEAD_KEY_LEN: Final = 32
# Sealed format v1: 0x01 || nonce[12] || ciphertext || tag[16].
_SEALED_OVERHEAD: Final = 1 + 12 + 16
_FINGERPRINT_LEN: Final = 32
_MAX_MESSAGE_LEN: Final = 16 * 1024 * 1024
# Sealed v1: context 1..1024 UTF-8 bytes; artifact at most
# 1157 + 1024 + 16 MiB (core MAX_ARTIFACT_LEN). The artifact
# format itself is not public API; these only bound inputs.
_MAX_SEALED_CONTEXT_LEN: Final = 1024
_MAX_SEALED_ARTIFACT_LEN: Final = 16_779_397
# Symmetric envelope v1 overhead: 0x01 || alg_id || nonce[12]
# || ciphertext || tag[16].
_SYMMETRIC_OVERHEAD: Final = 2 + 12 + 16
_MAX_SYMMETRIC_SEALED_LEN: Final = 16 * 1024 * 1024 + _SYMMETRIC_OVERHEAD

_NOT_COPYABLE: Final = "this object cannot be copied or pickled"
_NOT_CONSTRUCTIBLE: Final = "this handle cannot be constructed directly"
_IMMUTABLE: Final = "this object is immutable"

# Private construction token: secret-bearing handles can only be
# created by the operations that produce them, never by passing
# material (or a forged native object) to a public constructor.
_HANDLE_TOKEN: Final = object()


def _translate_native_error(
    exc: BaseException,
    invalid_argument_message: str | None = None,
) -> NexusQError:
    """Map a native boundary error to a public typed exception.

    Known errors are classified by their explicit internal
    category (first exception argument), not by message text.
    Anything unrecognized is an unexpected internal failure and
    is reported generically. ``invalid_argument_message`` lets a
    call site replace the generic fixed message for the
    ``invalid_argument`` category with its own fixed message;
    the native message text is still never used.
    """
    if isinstance(exc, (TypeError, ValueError)) and len(exc.args) == 2:
        category = exc.args[0]
        if isinstance(category, str):
            message = _ARGUMENT_ERROR_MESSAGES.get(category)
            if message is not None:
                return InvalidArgumentError(message)
            sealed = _SEALED_CATEGORY_ERRORS.get(category)
            if sealed is not None:
                sealed_code, sealed_message = sealed
                return SealedError(sealed_message, code=sealed_code)
            mapped = _CATEGORY_ERRORS.get(category)
            if mapped is not None:
                error_type, fixed_message = mapped
                if (
                    category == "invalid_argument"
                    and invalid_argument_message is not None
                ):
                    fixed_message = invalid_argument_message
                return error_type(fixed_message)
    return InternalError("internal error")


def version() -> str:
    """Return the NEXUS-Q version string."""
    return cast(str, _native.version())


def backend_info() -> dict[str, str | None]:
    """Return truthful build-time backend metadata.

    Keys:
      backend: cryptographic backend actually compiled in
        (``"rustcrypto"`` for official wheels, ``"native"`` for
        native opt-in source builds).
      backend_version: version of that backend component, or
        ``None``. Neither backend currently exposes an independent
        verifiable component version distinct from the NEXUS-Q
        release version, so ``None`` is reported rather than
        inventing or reusing the NEXUS-Q version.
      build_variant: ``"official"`` for the official wheel
        configuration (RustCrypto), ``"native-opt-in"`` when the
        native backend was explicitly enabled at build time.
    """
    return cast("dict[str, str | None]", _native.backend_info())


class KemAlgorithm(StrEnum):
    """Key-encapsulation algorithms exposed to Python.

    ``HYBRID_ML_KEM_1024_X25519`` is a NEXUS-Q hybrid combiner
    (ML-KEM-1024 plus X25519). It is not X-Wing; ``X_WING`` is
    the X-Wing construction (ML-KEM-768 plus X25519). The two
    are distinct algorithms with distinct keys and ciphertexts
    and must not be interchanged.
    """

    ML_KEM_512 = "ml-kem-512"
    ML_KEM_768 = "ml-kem-768"
    X_WING = "x-wing"
    HYBRID_ML_KEM_1024_X25519 = "hybrid-ml-kem-1024-x25519"


# Exact encoded sizes per algorithm, mirrored from the Rust core
# constants. They are used only to reject wrong lengths with a
# fixed message before the native call; Rust validates again.
_PUBLIC_KEY_LENS: Final[dict[KemAlgorithm, int]] = {
    KemAlgorithm.ML_KEM_512: 800,
    KemAlgorithm.ML_KEM_768: 1184,
    KemAlgorithm.X_WING: 1216,
    KemAlgorithm.HYBRID_ML_KEM_1024_X25519: 1600,
}
_CIPHERTEXT_LENS: Final[dict[KemAlgorithm, int]] = {
    KemAlgorithm.ML_KEM_512: 768,
    KemAlgorithm.ML_KEM_768: 1088,
    KemAlgorithm.X_WING: 1120,
    KemAlgorithm.HYBRID_ML_KEM_1024_X25519: 1600,
}


def _require_algorithm(value: object) -> KemAlgorithm:
    if type(value) is not KemAlgorithm:
        raise InvalidArgumentError("algorithm must be a KemAlgorithm member")
    return value


def _require_bytes(value: object, name: str) -> bytes:
    # Exactly bytes: subclasses, bytearray, memoryview and str
    # are rejected so no mutable or aliased buffer crosses.
    if type(value) is not bytes:
        raise InvalidArgumentError(f"{name} must be bytes")
    return value


def _require_length(
    value: bytes,
    name: str,
    minimum: int,
    maximum: int,
) -> bytes:
    if not minimum <= len(value) <= maximum:
        if minimum == maximum:
            raise InvalidArgumentError(f"{name} has an invalid length")
        raise InvalidArgumentError(
            f"{name} must be between {minimum} and {maximum} bytes"
        )
    return value


def _copy_bytes(value: bytes) -> bytes:
    # bytes(value) and value[:] may return the same object for an
    # exact bytes input; go through bytearray so every access
    # returns a fresh copy that shares nothing with the handle.
    return bytes(bytearray(value))


def _native_bytes(value: object) -> bytes:
    if type(value) is not bytes:
        raise InternalError("internal error")
    return _copy_bytes(value)


def _check_native_algorithm(inner: Any, algorithm: KemAlgorithm) -> None:
    if getattr(inner, "algorithm", None) != algorithm.value:
        raise InternalError("internal error")


class _ImmutableHandle:
    """Base for KEM handles: immutable, uncopyable, identity-only.

    Equality and hashing are object identity (the defaults);
    they never depend on key material. Copying, deep-copying,
    pickling and state extraction all fail with a fixed
    ``TypeError``. Weak references are allowed: they export no
    material. There is no ``__dict__``; the native reference in
    its slot cannot be reassigned or deleted.
    """

    __slots__ = ()

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError(_IMMUTABLE)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(_IMMUTABLE)

    def __copy__(self) -> NoReturn:
        raise TypeError(_NOT_COPYABLE)

    def __deepcopy__(self, memo: dict[int, Any]) -> NoReturn:
        raise TypeError(_NOT_COPYABLE)

    def __reduce__(self) -> NoReturn:
        raise TypeError(_NOT_COPYABLE)

    def __reduce_ex__(self, protocol: SupportsIndex) -> NoReturn:
        raise TypeError(_NOT_COPYABLE)

    def __getstate__(self) -> NoReturn:
        raise TypeError(_NOT_COPYABLE)


class _CloseableHandle(_ImmutableHandle):
    """A secret-bearing handle with idempotent ``close()``.

    ``close()`` drops the Rust-owned secret material (zeroized
    according to the Rust types holding it; no total-zeroization
    claim is made). Using the handle after ``close()`` raises
    :class:`ClosedError`. The context-manager form closes on
    exit, including when the block raises. Only the algorithm
    and ``closed`` state remain readable after close; every
    other operation, including ``public_key`` and ``length``,
    raises :class:`ClosedError`.
    """

    __slots__ = ("_inner",)

    _inner: Any

    @property
    def closed(self) -> bool:
        """Whether ``close()`` has dropped the secret material."""
        return bool(self._inner.closed)

    def close(self) -> None:
        """Drop the secret material. Safe to call more than once."""
        if self.closed:
            return
        try:
            self._inner.close()
        except Exception as exc:
            raise _translate_native_error(exc) from None

    def __enter__(self) -> Self:
        if self.closed:
            raise ClosedError("handle is closed")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> Literal[False]:
        self.close()
        return False


class KemKeyPair(_CloseableHandle):
    """A KEM key pair whose private half never leaves Rust.

    Create one with :meth:`generate`. There is no seed or
    private-key import or export in this phase, and no public
    constructor accepts secret material. ``public_key`` returns
    a fresh ``bytes`` copy on every access.
    """

    __slots__ = ("_algorithm", "_public_key", "__weakref__")

    _algorithm: KemAlgorithm
    _public_key: bytes

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        # Only generate() may construct this handle; every direct
        # attempt fails with the same fixed TypeError.
        if kwargs or len(args) != 4 or args[0] is not _HANDLE_TOKEN:
            raise TypeError(_NOT_CONSTRUCTIBLE)
        object.__setattr__(self, "_inner", args[1])
        object.__setattr__(self, "_algorithm", args[2])
        object.__setattr__(self, "_public_key", args[3])

    @classmethod
    def generate(cls, algorithm: KemAlgorithm) -> "KemKeyPair":
        """Generate a fresh key pair for ``algorithm`` in Rust.

        ``algorithm`` must be a :class:`KemAlgorithm` member; a
        plain ``str`` is rejected with
        :class:`InvalidArgumentError` even if it equals a member
        value.
        """
        checked = _require_algorithm(algorithm)
        try:
            inner = _native._KemKeyPair.generate(checked.value)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        _check_native_algorithm(inner, checked)
        public_key = _native_bytes(inner.public_key)
        if len(public_key) != _PUBLIC_KEY_LENS[checked]:
            raise InternalError("internal error")
        return cls(_HANDLE_TOKEN, inner, checked, public_key)

    @property
    def algorithm(self) -> KemAlgorithm:
        """The algorithm this key pair was generated for."""
        return self._algorithm

    @property
    def public_key(self) -> bytes:
        """A fresh copy of the encoded public key.

        Raises :class:`ClosedError` after ``close()``, like
        every other operation on the handle; copy the public
        key out before closing if it is needed afterwards.
        """
        if self.closed:
            raise ClosedError("handle is closed")
        return _copy_bytes(self._public_key)

    def decapsulate(self, ciphertext: bytes) -> "SharedSecret":
        """Decapsulate ``ciphertext`` into a :class:`SharedSecret`.

        ``ciphertext`` must be exactly ``bytes`` of the exact
        length for the algorithm. For ML-KEM-512 and ML-KEM-768,
        implicit rejection applies: an altered ciphertext of
        valid length does not raise; it yields a different
        shared secret, and the mismatch only surfaces when a
        later AEAD ``open()`` fails. That behaviour is a
        property of those algorithms and is not generalized to
        the hybrid algorithms, whose other component may reject
        some inputs; in all cases, never treat a successful
        decapsulation as authentication of the sender.
        """
        if self.closed:
            raise ClosedError("handle is closed")
        checked = _require_bytes(ciphertext, "ciphertext")
        expected = _CIPHERTEXT_LENS[self._algorithm]
        _require_length(checked, "ciphertext", expected, expected)
        try:
            inner = self._inner.decapsulate(checked)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        return SharedSecret(_HANDLE_TOKEN, inner)

    def __repr__(self) -> str:
        return f"<KemKeyPair algorithm={self._algorithm.value} closed={self.closed}>"


class KemPublicKey(_ImmutableHandle):
    """An immutable KEM public key.

    Construction validates the exact encoded length for the
    algorithm and whatever structural checks the Rust core
    performs on the encoding. Acceptance does not prove that
    the bytes are a cryptographically valid public key, that
    they were honestly generated, that a matching private key
    exists, or anything about the identity of a holder; treat
    public keys from untrusted sources accordingly.

    For uniformity with the secret-bearing handles, instances
    cannot be copied or pickled in this phase; reconstruct one
    from ``algorithm`` and ``to_bytes()`` instead.
    """

    __slots__ = ("_algorithm", "_inner", "__weakref__")

    _algorithm: KemAlgorithm
    _inner: Any

    def __init__(self, algorithm: KemAlgorithm, public_key: bytes) -> None:
        checked_algorithm = _require_algorithm(algorithm)
        checked_key = _require_bytes(public_key, "public_key")
        expected = _PUBLIC_KEY_LENS[checked_algorithm]
        _require_length(checked_key, "public_key", expected, expected)
        try:
            inner = _native._KemPublicKey(checked_algorithm.value, checked_key)
        except Exception as exc:
            raise _translate_native_error(
                exc,
                "public_key is not accepted for the algorithm",
            ) from None
        _check_native_algorithm(inner, checked_algorithm)
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "_algorithm", checked_algorithm)

    @property
    def algorithm(self) -> KemAlgorithm:
        """The algorithm this public key belongs to."""
        return self._algorithm

    def to_bytes(self) -> bytes:
        """Return a fresh copy of the encoded public key."""
        try:
            encoded = self._inner.to_bytes()
        except Exception as exc:
            raise _translate_native_error(exc) from None
        result = _native_bytes(encoded)
        if len(result) != _PUBLIC_KEY_LENS[self._algorithm]:
            raise InternalError("internal error")
        return result

    def encapsulate(self) -> tuple[bytes, "SharedSecret"]:
        """Encapsulate to this key.

        Returns ``(ciphertext, shared_secret)``. The ciphertext
        is public; the shared secret stays in its opaque handle.
        """
        try:
            result = self._inner.encapsulate()
        except Exception as exc:
            raise _translate_native_error(exc) from None
        if type(result) is not tuple or len(result) != 2:
            raise InternalError("internal error")
        ciphertext = _native_bytes(result[0])
        if len(ciphertext) != _CIPHERTEXT_LENS[self._algorithm]:
            raise InternalError("internal error")
        return ciphertext, SharedSecret(_HANDLE_TOKEN, result[1])

    def fingerprint(self) -> bytes:
        """Return the 32-byte domain-separated public-key fingerprint.

        Computed in Rust over the algorithm and the encoded
        public key. It identifies these exact public bytes for
        comparison purposes only; it is not a guarantee of
        identity or authentication. Fingerprints are never
        computed over secret material.
        """
        try:
            result = self._inner.fingerprint()
        except Exception as exc:
            raise _translate_native_error(exc) from None
        fingerprint = _native_bytes(result)
        if len(fingerprint) != _FINGERPRINT_LEN:
            raise InternalError("internal error")
        return fingerprint

    def __repr__(self) -> str:
        return f"<KemPublicKey algorithm={self._algorithm.value}>"


class SharedSecret(_CloseableHandle):
    """An opaque KEM shared secret, held only in Rust.

    The only operation is :meth:`derive_key`. There is no raw
    export, no ``seal``/``open`` on this handle, and no
    fingerprint of secret material.
    """

    __slots__ = ("__weakref__",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if kwargs or len(args) != 2 or args[0] is not _HANDLE_TOKEN:
            raise TypeError(_NOT_CONSTRUCTIBLE)
        object.__setattr__(self, "_inner", args[1])

    def derive_key(
        self,
        context: bytes,
        info: bytes = b"",
        length: int = 32,
    ) -> "DerivedKey":
        """Derive a :class:`DerivedKey` with HKDF-SHA256 in Rust.

        ``context`` is required, must be exactly ``bytes`` and
        1..1024 bytes long, and domain-separates the derivation:
        use a distinct, stable context per protocol purpose.
        ``info`` is optional additional separation material,
        0..1024 bytes. ``length`` is the derived-key length in
        bytes, 16..64; only a 32-byte derived key can seal and
        open. The shared secret itself is not consumed; close
        this handle when it is no longer needed.
        """
        if self.closed:
            raise ClosedError("handle is closed")
        checked_context = _require_bytes(context, "context")
        _require_length(checked_context, "context", 1, _MAX_CONTEXT_LEN)
        checked_info = _require_bytes(info, "info")
        _require_length(checked_info, "info", 0, _MAX_INFO_LEN)
        if type(length) is not int:
            raise InvalidArgumentError("length must be an int")
        if not _MIN_DERIVED_KEY_LEN <= length <= _MAX_DERIVED_KEY_LEN:
            raise InvalidArgumentError(
                "length must be between "
                f"{_MIN_DERIVED_KEY_LEN} and {_MAX_DERIVED_KEY_LEN}"
            )
        try:
            inner = self._inner.derive_key(
                checked_context,
                checked_info,
                length,
            )
        except Exception as exc:
            raise _translate_native_error(exc) from None
        if getattr(inner, "length", None) != length:
            raise InternalError("internal error")
        return DerivedKey(_HANDLE_TOKEN, inner, length)

    def __repr__(self) -> str:
        return f"<SharedSecret closed={self.closed}>"


class DerivedKey(_CloseableHandle):
    """An opaque derived key, held only in Rust.

    A 32-byte derived key seals and opens with ChaCha20-Poly1305
    in Rust. Other lengths exist for protocols that need key
    material inside Rust only; they cannot seal or open, and no
    length can be exported or re-derived from.
    """

    __slots__ = ("_length", "__weakref__")

    _length: int

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if kwargs or len(args) != 3 or args[0] is not _HANDLE_TOKEN:
            raise TypeError(_NOT_CONSTRUCTIBLE)
        object.__setattr__(self, "_inner", args[1])
        object.__setattr__(self, "_length", args[2])

    @property
    def length(self) -> int:
        """The derived-key length in bytes (never the material).

        Raises :class:`ClosedError` after ``close()``; the
        length remains visible in the redacted ``repr``.
        """
        if self.closed:
            raise ClosedError("handle is closed")
        return self._length

    def _require_aead_length(self) -> None:
        if self.closed:
            raise ClosedError("handle is closed")
        if self._length != _AEAD_KEY_LEN:
            raise InvalidArgumentError(
                "seal and open require a 32-byte derived key",
            )

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Seal ``plaintext`` with ChaCha20-Poly1305 in Rust.

        Only for a 32-byte derived key. ``plaintext`` must be
        exactly ``bytes`` of at most 16 MiB; ``aad`` is optional
        associated data, exactly ``bytes`` of at most 8192
        bytes, authenticated but not encrypted. The nonce is
        generated randomly in Rust and is never controlled from
        Python. The result is the Python AEAD v1 envelope
        ``0x01 || nonce[12] || ciphertext || tag[16]``; it is
        not a universal format and not a substitute for the
        Sealed v1 format.
        """
        self._require_aead_length()
        checked_plaintext = _require_bytes(plaintext, "plaintext")
        _require_length(checked_plaintext, "plaintext", 0, _MAX_PLAINTEXT_LEN)
        checked_aad = _require_bytes(aad, "aad")
        _require_length(checked_aad, "aad", 0, _MAX_AAD_LEN)
        try:
            sealed = self._inner.seal(checked_plaintext, checked_aad)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        result = _native_bytes(sealed)
        if len(result) != len(checked_plaintext) + _SEALED_OVERHEAD:
            raise InternalError("internal error")
        return result

    def open(self, sealed: bytes, aad: bytes = b"") -> bytes:
        """Open a value produced by :meth:`seal` under this key.

        Only for a 32-byte derived key. ``sealed`` must be
        exactly ``bytes`` of at most 16 MiB plus the 29-byte
        envelope overhead, and ``aad`` must
        match the value given to ``seal``. A wrong key, wrong
        ``aad``, tampering, an unknown envelope version or an
        impossible length all raise the same generic
        :class:`AeadError`. The returned plaintext ``bytes``
        leaves the Rust wiping perimeter; CPython does not
        guarantee its zeroization.
        """
        self._require_aead_length()
        checked_sealed = _require_bytes(sealed, "sealed")
        _require_length(checked_sealed, "sealed", 0, _MAX_SEALED_LEN)
        checked_aad = _require_bytes(aad, "aad")
        _require_length(checked_aad, "aad", 0, _MAX_AAD_LEN)
        try:
            plaintext = self._inner.open(checked_sealed, checked_aad)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        return _native_bytes(plaintext)

    def __repr__(self) -> str:
        return f"<DerivedKey length={self._length} closed={self.closed}>"


class SignatureAlgorithm(StrEnum):
    """Signature algorithms exposed to Python."""

    ML_DSA_44 = "ml-dsa-44"
    ML_DSA_65 = "ml-dsa-65"
    ML_DSA_87 = "ml-dsa-87"
    SLH_DSA_SHAKE_128F = "slh-dsa-shake-128f"
    ED25519 = "ed25519"


_SIGNING_PUBLIC_KEY_LENS: Final[dict[SignatureAlgorithm, int]] = {
    SignatureAlgorithm.ML_DSA_44: 1312,
    SignatureAlgorithm.ML_DSA_65: 1952,
    SignatureAlgorithm.ML_DSA_87: 2592,
    SignatureAlgorithm.SLH_DSA_SHAKE_128F: 32,
    SignatureAlgorithm.ED25519: 32,
}
_SIGNATURE_LENS: Final[dict[SignatureAlgorithm, int]] = {
    SignatureAlgorithm.ML_DSA_44: 2420,
    SignatureAlgorithm.ML_DSA_65: 3309,
    SignatureAlgorithm.ML_DSA_87: 4627,
    SignatureAlgorithm.SLH_DSA_SHAKE_128F: 17088,
    SignatureAlgorithm.ED25519: 64,
}


def _require_signature_algorithm(value: object) -> SignatureAlgorithm:
    if type(value) is not SignatureAlgorithm:
        raise InvalidArgumentError("algorithm must be a SignatureAlgorithm member")
    return value


def _check_native_signature_algorithm(
    inner: Any, algorithm: SignatureAlgorithm
) -> None:
    if getattr(inner, "algorithm", None) != algorithm.value:
        raise InternalError("internal error")


class SigningKeyPair(_CloseableHandle):
    """A signing key pair whose private half never leaves Rust.

    Create one with :meth:`generate`. There is no seed or
    private-key import or export in this phase, and no public
    constructor accepts secret material. ``public_key`` returns
    a fresh ``bytes`` copy on every access.
    """

    __slots__ = ("_algorithm", "_public_key", "__weakref__")

    _algorithm: SignatureAlgorithm
    _public_key: bytes

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if kwargs or len(args) != 4 or args[0] is not _HANDLE_TOKEN:
            raise TypeError(_NOT_CONSTRUCTIBLE)
        object.__setattr__(self, "_inner", args[1])
        object.__setattr__(self, "_algorithm", args[2])
        object.__setattr__(self, "_public_key", args[3])

    @classmethod
    def generate(cls, algorithm: SignatureAlgorithm) -> "SigningKeyPair":
        """Generate a fresh key pair for ``algorithm`` in Rust.

        ``algorithm`` must be a :class:`SignatureAlgorithm`
        member; a plain ``str`` is rejected even if it equals a
        member value.
        """
        checked = _require_signature_algorithm(algorithm)
        try:
            inner = _native._SigningKeyPair.generate(checked.value)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        _check_native_signature_algorithm(inner, checked)
        public_key = _native_bytes(inner.public_key)
        if len(public_key) != _SIGNING_PUBLIC_KEY_LENS[checked]:
            raise InternalError("internal error")
        return cls(_HANDLE_TOKEN, inner, checked, public_key)

    @property
    def algorithm(self) -> SignatureAlgorithm:
        """The algorithm this key pair was generated for."""
        return self._algorithm

    @property
    def public_key(self) -> bytes:
        """A fresh copy of the encoded public key.

        Raises :class:`ClosedError` after ``close()``.
        """
        if self.closed:
            raise ClosedError("handle is closed")
        return _copy_bytes(self._public_key)

    def sign(self, message: bytes) -> bytes:
        """Sign ``message`` (exactly ``bytes``, at most 16 MiB).

        Context is empty and fixed in Rust, not exposed.
        RustCrypto routes are deterministic; native-backend
        ML-DSA-65 is hedged. SLH-DSA signing is comparatively
        slow; no timing is promised.
        """
        if self.closed:
            raise ClosedError("handle is closed")
        checked = _require_bytes(message, "message")
        _require_length(checked, "message", 0, _MAX_MESSAGE_LEN)
        try:
            signature = self._inner.sign(checked)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        result = _native_bytes(signature)
        if len(result) != _SIGNATURE_LENS[self._algorithm]:
            raise InternalError("internal error")
        return result

    def __repr__(self) -> str:
        return (
            f"<SigningKeyPair algorithm={self._algorithm.value} closed={self.closed}>"
        )


class VerifyingKey(_ImmutableHandle):
    """An immutable signature verifying key.

    Construction validates the exact encoded length and the
    checks core performs per algorithm: Ed25519 also decodes
    the curve point, while ML-DSA/SLH-DSA encodings of correct
    length are accepted without that proving cryptographic
    validity, honest generation, a matching private key, or
    holder identity.

    For uniformity, instances cannot be copied or pickled;
    reconstruct from ``algorithm`` and ``to_bytes()``.
    """

    __slots__ = ("_algorithm", "_inner", "__weakref__")

    _algorithm: SignatureAlgorithm
    _inner: Any

    def __init__(self, algorithm: SignatureAlgorithm, public_key: bytes) -> None:
        checked_algorithm = _require_signature_algorithm(algorithm)
        checked_key = _require_bytes(public_key, "public_key")
        expected = _SIGNING_PUBLIC_KEY_LENS[checked_algorithm]
        _require_length(checked_key, "public_key", expected, expected)
        try:
            inner = _native._VerifyingKey(checked_algorithm.value, checked_key)
        except Exception as exc:
            raise _translate_native_error(
                exc,
                "public_key is not accepted for the algorithm",
            ) from None
        _check_native_signature_algorithm(inner, checked_algorithm)
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "_algorithm", checked_algorithm)

    @property
    def algorithm(self) -> SignatureAlgorithm:
        """The algorithm this verifying key belongs to."""
        return self._algorithm

    def to_bytes(self) -> bytes:
        """Return a fresh copy of the encoded public key."""
        try:
            encoded = self._inner.to_bytes()
        except Exception as exc:
            raise _translate_native_error(exc) from None
        result = _native_bytes(encoded)
        if len(result) != _SIGNING_PUBLIC_KEY_LENS[self._algorithm]:
            raise InternalError("internal error")
        return result

    def _checked_message_signature(
        self, message: bytes, signature: bytes
    ) -> tuple[bytes, bytes]:
        checked_message = _require_bytes(message, "message")
        _require_length(checked_message, "message", 0, _MAX_MESSAGE_LEN)
        checked_signature = _require_bytes(signature, "signature")
        expected = _SIGNATURE_LENS[self._algorithm]
        _require_length(checked_signature, "signature", expected, expected)
        return checked_message, checked_signature

    def verify(self, message: bytes, signature: bytes) -> None:
        """Verify ``signature`` over ``message``.

        Wrong type or length raises
        :class:`InvalidArgumentError`; a correct-length
        signature that is malformed or does not verify raises
        :class:`SignatureVerificationError`; internal backend
        failure raises :class:`SignatureError`.
        """
        checked_message, checked_signature = self._checked_message_signature(
            message, signature
        )
        try:
            self._inner.verify(checked_message, checked_signature)
        except Exception as exc:
            raise _translate_native_error(exc) from None

    def is_valid(self, message: bytes, signature: bytes) -> bool:
        """Whether ``signature`` verifies over ``message``.

        ``False`` only for a correct-length signature that is
        malformed or does not verify. Wrong type/length raises
        :class:`InvalidArgumentError` and internal failure
        raises :class:`SignatureError`; neither becomes
        ``False`` silently.
        """
        try:
            self.verify(message, signature)
        except SignatureVerificationError:
            return False
        return True

    def fingerprint(self) -> bytes:
        """Return the 32-byte domain-separated fingerprint.

        Computed in Rust over algorithm and public key, in a
        domain separate from KEM fingerprints. Comparison aid
        only; not identity or authentication. Never computed
        over secret material.
        """
        try:
            result = self._inner.fingerprint()
        except Exception as exc:
            raise _translate_native_error(exc) from None
        fingerprint = _native_bytes(result)
        if len(fingerprint) != _FINGERPRINT_LEN:
            raise InternalError("internal error")
        return fingerprint

    def __repr__(self) -> str:
        return f"<VerifyingKey algorithm={self._algorithm.value}>"


def _require_sealed_context(value: object) -> str:
    # Exactly str (bytes/subclasses rejected). Length is counted
    # in UTF-8 bytes, not characters; NUL/U+FEFF and the exact
    # bounds are revalidated in Rust by core, the single source
    # of truth for context rules.
    if type(value) is not str:
        raise InvalidArgumentError("context must be str")
    try:
        encoded_len = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise InvalidArgumentError("context must be encodable as UTF-8") from None
    if not 1 <= encoded_len <= _MAX_SEALED_CONTEXT_LEN:
        raise InvalidArgumentError(
            f"context must be between 1 and {_MAX_SEALED_CONTEXT_LEN} UTF-8 bytes"
        )
    if "\x00" in value or "\ufeff" in value:
        raise InvalidArgumentError("context must not contain NUL or U+FEFF")
    return value


def sealed_seal(recipient: KemPublicKey, context: str, plaintext: bytes) -> bytes:
    """Seal ``plaintext`` to an X-Wing recipient (Sealed v1).

    ``recipient`` must be exactly a :class:`KemPublicKey` with
    algorithm ``KemAlgorithm.X_WING``; any other type or
    algorithm raises :class:`InvalidArgumentError`. ``context``
    is mandatory public UTF-8 (exactly ``str``, 1..1024 UTF-8
    bytes, no NUL/U+FEFF), authenticated and visible in the
    artifact; it must be supplied byte-for-byte to
    :func:`sealed_open` and must not contain secrets.
    ``plaintext`` is exactly ``bytes``, at most 16 MiB.

    Returns the frozen core artifact (NQSL v1, suite 0x0001:
    X-Wing + HKDF-SHA256 + AES-256-GCM) with no Python
    envelope. This does not authenticate the sender: anyone
    who knows the recipient public key can create a valid
    artifact, and there is no replay protection. Not
    interchangeable with the ``DerivedKey`` or ``SymmetricKey``
    envelopes.
    """
    if type(recipient) is not KemPublicKey:
        raise InvalidArgumentError("recipient must be a KemPublicKey")
    if recipient.algorithm is not KemAlgorithm.X_WING:
        raise InvalidArgumentError("recipient must use KemAlgorithm.X_WING")
    checked_context = _require_sealed_context(context)
    checked_plaintext = _require_bytes(plaintext, "plaintext")
    _require_length(checked_plaintext, "plaintext", 0, _MAX_PLAINTEXT_LEN)
    try:
        artifact = _native.sealed_seal(
            recipient._inner, checked_context, checked_plaintext
        )
    except Exception as exc:
        raise _translate_native_error(exc) from None
    return _native_bytes(artifact)


def sealed_open(recipient: KemKeyPair, context: str, artifact: bytes) -> bytes:
    """Open a Sealed v1 ``artifact`` with an X-Wing key pair.

    ``recipient`` must be exactly a :class:`KemKeyPair` with
    algorithm ``KemAlgorithm.X_WING`` (closed raises
    :class:`ClosedError`); ``context`` must match the sealing
    context byte-for-byte; ``artifact`` is exactly ``bytes``
    of at most 16,779,397 bytes, validated before core.

    Fail-closed: unknown suite raises :class:`SealedError`
    code ``unsupported_suite`` and structural damage code
    ``invalid_artifact``; after structural validation, wrong
    context, wrong recipient and cryptographic tampering all
    raise the identical generic ``open_failed``. Opening does
    not authenticate the sender. The returned plaintext
    ``bytes`` leaves the Rust wiping perimeter; CPython does
    not guarantee its zeroization.
    """
    if type(recipient) is not KemKeyPair:
        raise InvalidArgumentError("recipient must be a KemKeyPair")
    if recipient.algorithm is not KemAlgorithm.X_WING:
        raise InvalidArgumentError("recipient must use KemAlgorithm.X_WING")
    if recipient.closed:
        raise ClosedError("handle is closed")
    checked_context = _require_sealed_context(context)
    checked_artifact = _require_bytes(artifact, "artifact")
    _require_length(checked_artifact, "artifact", 0, _MAX_SEALED_ARTIFACT_LEN)
    try:
        plaintext = _native.sealed_open(
            recipient._inner, checked_context, checked_artifact
        )
    except Exception as exc:
        raise _translate_native_error(exc) from None
    return _native_bytes(plaintext)


class SymmetricAlgorithm(StrEnum):
    """Symmetric AEAD algorithms exposed to Python."""

    AES_256_GCM = "aes-256-gcm"
    CHACHA20_POLY1305 = "chacha20-poly1305"


def _require_symmetric_algorithm(value: object) -> SymmetricAlgorithm:
    if type(value) is not SymmetricAlgorithm:
        raise InvalidArgumentError("algorithm must be a SymmetricAlgorithm member")
    return value


class SymmetricKey(_CloseableHandle):
    """An opaque symmetric AEAD key, held only in Rust.

    Create one with :meth:`generate` (the only creation path
    in this phase): no raw-key import or export, no derivation
    from ``SharedSecret``, no public constructor accepting
    material. The envelope is
    ``0x01 || alg_id || nonce[12] || ciphertext || tag[16]``
    with a random Rust nonce; it is not interchangeable with
    the ``DerivedKey`` envelope or Sealed v1 artifacts.
    """

    __slots__ = ("_algorithm", "__weakref__")

    _algorithm: SymmetricAlgorithm

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if kwargs or len(args) != 3 or args[0] is not _HANDLE_TOKEN:
            raise TypeError(_NOT_CONSTRUCTIBLE)
        object.__setattr__(self, "_inner", args[1])
        object.__setattr__(self, "_algorithm", args[2])

    @classmethod
    def generate(cls, algorithm: SymmetricAlgorithm) -> "SymmetricKey":
        """Generate a fresh random key for ``algorithm`` in Rust.

        ``algorithm`` must be a :class:`SymmetricAlgorithm`
        member; a plain ``str`` is rejected even if it equals
        a member value. Randomness failure raises
        :class:`AeadError`, never a panic.
        """
        checked = _require_symmetric_algorithm(algorithm)
        try:
            inner = _native._SymmetricKey.generate(checked.value)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        if getattr(inner, "algorithm", None) != checked.value:
            raise InternalError("internal error")
        return cls(_HANDLE_TOKEN, inner, checked)

    @property
    def algorithm(self) -> SymmetricAlgorithm:
        """The algorithm this key was generated for."""
        return self._algorithm

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Seal ``plaintext`` under this key.

        Exactly ``bytes``, at most 16 MiB; ``aad`` exactly
        ``bytes``, at most 8192 bytes, authenticated but not
        encrypted. The nonce is random in Rust and never
        controlled or exposed separately from Python.
        """
        if self.closed:
            raise ClosedError("handle is closed")
        checked_plaintext = _require_bytes(plaintext, "plaintext")
        _require_length(checked_plaintext, "plaintext", 0, _MAX_PLAINTEXT_LEN)
        checked_aad = _require_bytes(aad, "aad")
        _require_length(checked_aad, "aad", 0, _MAX_AAD_LEN)
        try:
            sealed = self._inner.seal(checked_plaintext, checked_aad)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        result = _native_bytes(sealed)
        if len(result) != len(checked_plaintext) + _SYMMETRIC_OVERHEAD:
            raise InternalError("internal error")
        return result

    def open(self, sealed: bytes, aad: bytes = b"") -> bytes:
        """Open a value produced by :meth:`seal` under this key.

        ``aad`` must match. Wrong key, wrong ``aad``,
        tampering, unknown version, an envelope for the other
        algorithm or an impossible length all raise the same
        generic :class:`AeadError`. Returned plaintext leaves
        the Rust wiping perimeter; CPython does not guarantee
        its zeroization.
        """
        if self.closed:
            raise ClosedError("handle is closed")
        checked_sealed = _require_bytes(sealed, "sealed")
        _require_length(checked_sealed, "sealed", 0, _MAX_SYMMETRIC_SEALED_LEN)
        checked_aad = _require_bytes(aad, "aad")
        _require_length(checked_aad, "aad", 0, _MAX_AAD_LEN)
        try:
            plaintext = self._inner.open(checked_sealed, checked_aad)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        return _native_bytes(plaintext)

    def __repr__(self) -> str:
        return f"<SymmetricKey algorithm={self._algorithm.value} closed={self.closed}>"


class Vault:
    """A vault file on disk (metadata handle only).

    No password, key material or unlocked state is stored in this
    object.
    """

    __slots__ = ("_inner",)

    def __init__(self, inner: Any) -> None:
        self._inner: Any = inner

    @classmethod
    def create(
        cls, path: str, password: str | bytes | bytearray, label: str | None = None
    ) -> "Vault":
        """Create a new vault at ``path`` with ``password``.

        ``password`` accepts ``str | bytes | bytearray``. A
        ``bytearray`` is overwritten with zeros best-effort after
        copying into zeroizing Rust memory; immutable ``str`` /
        ``bytes`` originals cannot be wiped by the binding.
        """
        try:
            inner = _native.Vault.create(path, password, label)
        except Exception as exc:
            raise _translate_native_error(exc) from None
        return cls(inner)

    @property
    def path(self) -> str:
        """Path of the vault file."""
        return cast(str, self._inner.path)

    @property
    def format_version(self) -> int:
        """Format version of the vault file."""
        return cast(int, self._inner.format_version)

    def __repr__(self) -> str:
        return repr(self._inner)


__all__ = [
    "__version__",
    "version",
    "backend_info",
    "KemAlgorithm",
    "KemKeyPair",
    "KemPublicKey",
    "SharedSecret",
    "DerivedKey",
    "SignatureAlgorithm",
    "SigningKeyPair",
    "VerifyingKey",
    "sealed_seal",
    "sealed_open",
    "SymmetricAlgorithm",
    "SymmetricKey",
    "Vault",
    "NexusQError",
    "InvalidArgumentError",
    "ClosedError",
    "KemError",
    "AeadError",
    "SignatureError",
    "SignatureVerificationError",
    "SealedError",
    "VaultError",
    "InternalError",
]
