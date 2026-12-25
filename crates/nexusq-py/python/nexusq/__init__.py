"""NEXUS-Q for Python.

Public API surface. The native boundary is the private
``nexusq._native`` module; this package controls exactly what is
exported. No cryptography is implemented in Python: operations
delegate to the Rust core.
"""

from . import _native
from .exceptions import (
    InternalError,
    InvalidArgumentError,
    NexusQError,
    VaultError,
)

# Version comes from the Rust crate (Cargo is the single source of
# truth in this phase); there is no second manual version here.
__version__ = _native.__version__

# Sanitized messages raised by the native boundary for known
# argument errors. Anything else from the core is reported as a
# generic VaultError so internal detail never crosses.
_KNOWN_ARGUMENT_MESSAGES = {
    "password must be str, bytes or bytearray",
    "password str must be encodable as UTF-8",
    "path must be str",
    "path must be encodable as UTF-8",
    "label must be str or None",
    "label must be encodable as UTF-8",
}


def version():
    """Return the NEXUS-Q version string."""
    return _native.version()


def backend_info():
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
    return _native.backend_info()


class Vault:
    """A vault file on disk (metadata handle only).

    No password, key material or unlocked state is stored in this
    object.
    """

    __slots__ = ("_inner",)

    def __init__(self, inner):
        self._inner = inner

    @classmethod
    def create(cls, path, password, label=None):
        """Create a new vault at ``path`` with ``password``.

        ``password`` accepts ``str | bytes | bytearray``. A
        ``bytearray`` is overwritten with zeros best-effort after
        copying into zeroizing Rust memory; immutable ``str`` /
        ``bytes`` originals cannot be wiped by the binding.
        """
        try:
            inner = _native.Vault.create(path, password, label)
        except (TypeError, ValueError) as exc:
            message = str(exc)
            if message in _KNOWN_ARGUMENT_MESSAGES:
                raise InvalidArgumentError(message) from None
            if isinstance(exc, ValueError):
                raise VaultError("vault operation failed") from None
            raise InternalError("internal error") from None
        except Exception:
            raise InternalError("internal error") from None
        return cls(inner)

    @property
    def path(self):
        """Path of the vault file."""
        return self._inner.path

    @property
    def format_version(self):
        """Format version of the vault file."""
        return self._inner.format_version

    def __repr__(self):
        return repr(self._inner)


__all__ = [
    "__version__",
    "version",
    "backend_info",
    "Vault",
    "NexusQError",
    "InvalidArgumentError",
    "VaultError",
    "InternalError",
]
