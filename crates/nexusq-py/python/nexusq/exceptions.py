"""Typed exceptions for the public NEXUS-Q Python API.

Only the exceptions needed by the current public surface exist.
Every error carries a stable machine-readable ``code`` that is
independent of the human-readable message. The code is defined by
the exception class and exposed read-only; it cannot be supplied
or overwritten through the constructor. Messages are sanitized:
they never embed passwords, buffers, internal paths or Rust
internals.
"""

from typing import ClassVar


class NexusQError(Exception):
    """Base class for all NEXUS-Q Python errors."""

    _code: ClassVar[str] = "nexusq_error"

    def __init__(self, message: str) -> None:
        super().__init__(message)

    @property
    def code(self) -> str:
        """Stable machine-readable error code for this class."""
        return type(self)._code


class InvalidArgumentError(NexusQError, TypeError):
    """An argument had the wrong type or an invalid value."""

    _code: ClassVar[str] = "invalid_argument"


class ClosedError(NexusQError, RuntimeError):
    """A secret-bearing handle was used after ``close()``."""

    _code: ClassVar[str] = "closed"


class KemError(NexusQError, ValueError):
    """A key-encapsulation operation failed in the Rust core.

    The message is deliberately generic: it carries no key,
    ciphertext or Rust-internal detail.
    """

    _code: ClassVar[str] = "kem_error"


class AeadError(NexusQError, ValueError):
    """Authenticated encryption or decryption failed.

    Authentication failure, an unknown sealed-format version, an
    impossible sealed length, a wrong key and a wrong associated
    data value are deliberately indistinguishable.
    """

    _code: ClassVar[str] = "aead_error"


class SignatureError(NexusQError, ValueError):
    """A signature operation failed in the Rust core.

    Internal/backend failure only; an invalid signature is
    :class:`SignatureVerificationError`, never this class.
    """

    _code: ClassVar[str] = "signature_error"


class SignatureVerificationError(NexusQError, ValueError):
    """A signature did not verify.

    Correct-length but malformed or non-verifying signatures
    are deliberately indistinguishable.
    """

    _code: ClassVar[str] = "signature_verification_failed"


class SealedError(NexusQError, ValueError):
    """A Sealed v1 operation failed in the Rust core.

    ``code`` is the stable core code for this failure:
    ``unsupported_suite``, ``invalid_artifact``, ``open_failed``,
    ``randomness_failed`` or ``encryption_failed``. Structural
    and unknown-suite rejections keep their own codes; after
    structural validation, wrong context, wrong recipient and
    cryptographic tampering are deliberately indistinguishable
    as ``open_failed``. The message is fixed and sanitized.
    """

    _code: ClassVar[str] = "sealed_error"
    _CODES: ClassVar[frozenset[str]] = frozenset(
        {
            "unsupported_suite",
            "invalid_artifact",
            "open_failed",
            "randomness_failed",
            "encryption_failed",
        }
    )

    def __init__(self, message: str, code: str = "open_failed") -> None:
        if code not in self._CODES:
            raise ValueError("unknown sealed error code")
        super().__init__(message)
        self._sealed_code = code

    @property
    def code(self) -> str:
        """Stable machine-readable core code for this failure."""
        return self._sealed_code


class VaultError(NexusQError, ValueError):
    """A vault operation failed in the Rust core."""

    _code: ClassVar[str] = "vault_error"


class InternalError(NexusQError, RuntimeError):
    """An unexpected internal failure.

    The message is deliberately generic: internal detail is not
    exposed across the boundary.
    """

    _code: ClassVar[str] = "internal_error"


__all__ = [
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
