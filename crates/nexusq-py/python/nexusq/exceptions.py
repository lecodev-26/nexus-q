"""Typed exceptions for the public NEXUS-Q Python API.

Only the exceptions needed by the current public surface exist.
Every error carries a stable machine-readable ``code`` that is
independent of the human-readable message. Messages are sanitized:
they never embed passwords, buffers, internal paths or Rust
internals.
"""


class NexusQError(Exception):
    """Base class for all NEXUS-Q Python errors."""

    code = "nexusq_error"

    def __init__(self, message, code=None):
        super().__init__(message)
        if code is not None:
            self.code = code


class InvalidArgumentError(NexusQError, TypeError):
    """An argument had the wrong type or an invalid value."""

    code = "invalid_argument"


class VaultError(NexusQError, ValueError):
    """A vault operation failed in the Rust core."""

    code = "vault_error"


class InternalError(NexusQError, RuntimeError):
    """An unexpected internal failure.

    The message is deliberately generic: internal detail is not
    exposed across the boundary.
    """

    code = "internal_error"


__all__ = [
    "NexusQError",
    "InvalidArgumentError",
    "VaultError",
    "InternalError",
]
