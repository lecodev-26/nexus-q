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
_VAULT_ERROR_CATEGORY = "vault_error"


def _translate_native_error(exc):
    """Map a native boundary error to a public typed exception.

    Known errors are classified by their explicit internal
    category (first exception argument), not by message text.
    Anything unrecognized is an unexpected internal failure and
    is reported generically.
    """
    if isinstance(exc, (TypeError, ValueError)) and len(exc.args) == 2:
        category = exc.args[0]
        if isinstance(category, str):
            message = _ARGUMENT_ERROR_MESSAGES.get(category)
            if message is not None:
                return InvalidArgumentError(message)
            if category == _VAULT_ERROR_CATEGORY:
                return VaultError("vault operation failed")
    return InternalError("internal error")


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
        except Exception as exc:
            raise _translate_native_error(exc) from None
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
