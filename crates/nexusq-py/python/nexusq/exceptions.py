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
    "VaultError",
    "InternalError",
]
