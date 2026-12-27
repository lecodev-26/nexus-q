"""A4 secret canaries and typed-exception smoke checks."""

import os
import tempfile

import nexusq
from nexusq import InternalError, InvalidArgumentError, NexusQError, VaultError

CANARY = "canary-password-337-do-not-leak"
tmp = tempfile.mkdtemp()


def path(name):
    return os.path.join(tmp, name)


v = nexusq.Vault.create(path("str.nqv"), CANARY)
assert CANARY not in repr(v), repr(v)
v = nexusq.Vault.create(path("bytes.nqv"), CANARY.encode())
assert CANARY not in repr(v), repr(v)
buf = bytearray(CANARY.encode())
v = nexusq.Vault.create(path("bytearray.nqv"), buf, "label")
assert bytes(buf) == bytes(len(CANARY)), "bytearray not wiped"
assert CANARY not in repr(v), repr(v)

# Core failure: typed VaultError, stable code, sanitized.
buf = bytearray(CANARY.encode())
try:
    nexusq.Vault.create(path("bytearray.nqv"), buf)
except VaultError as exc:
    assert isinstance(exc, NexusQError)
    assert exc.code == "vault_error", exc.code
    assert CANARY not in str(exc), str(exc)
    assert tmp not in str(exc), str(exc)
else:
    raise AssertionError("expected failure for existing vault")
assert bytes(buf) == bytes(len(CANARY)), "bytearray not wiped on core failure"

# Validation failures: InvalidArgumentError with stable code.
for bad_args in [(123, None), (path("x.nqv"), 123)]:
    buf = bytearray(CANARY.encode())
    try:
        nexusq.Vault.create(bad_args[0], buf, bad_args[1])
    except InvalidArgumentError as exc:
        assert exc.code == "invalid_argument", exc.code
        assert CANARY not in str(exc), str(exc)
    else:
        raise AssertionError("expected validation failure")
    assert bytes(buf) == bytes(len(CANARY)), "bytearray not wiped on validation failure"

for bad in [123, None, [CANARY], memoryview(CANARY.encode())]:
    try:
        nexusq.Vault.create(path("bad.nqv"), bad)
    except InvalidArgumentError as exc:
        assert CANARY not in str(exc), str(exc)
    else:
        raise AssertionError(f"expected failure for {type(bad)}")
try:
    nexusq.Vault.create(path("bad.nqv"), "\ud800" + CANARY)
except InvalidArgumentError as exc:
    assert CANARY not in str(exc), str(exc)
else:
    raise AssertionError("expected failure for lone surrogate")
# Immutable codes: fixed per class, read-only property,
# never settable through the constructor.
expected_codes = {
    NexusQError: "nexusq_error",
    InvalidArgumentError: "invalid_argument",
    VaultError: "vault_error",
    InternalError: "internal_error",
}
for cls, code in expected_codes.items():
    exc = cls("message")
    assert exc.code == code, (cls, exc.code)
    try:
        cls("message", code="overwritten")
    except TypeError:
        pass
    else:
        raise AssertionError(f"{cls} accepted a code argument")
    try:
        exc.code = "overwritten"
    except AttributeError:
        pass
    else:
        raise AssertionError(f"{cls}.code is writable")
    assert exc.code == code, (cls, exc.code)

# Classification depends on the explicit internal
# category, not the message text: reworded native errors
# (even carrying the canary) map to the same public type,
# code and fixed sanitized message.
for category, cls, code in [
    ("invalid_password_type", InvalidArgumentError, "invalid_argument"),
    ("invalid_password_encoding", InvalidArgumentError, "invalid_argument"),
    ("invalid_path_type", InvalidArgumentError, "invalid_argument"),
    ("invalid_path_encoding", InvalidArgumentError, "invalid_argument"),
    ("invalid_label_type", InvalidArgumentError, "invalid_argument"),
    ("invalid_label_encoding", InvalidArgumentError, "invalid_argument"),
    ("vault_error", VaultError, "vault_error"),
]:
    native = TypeError(category, "reworded text " + CANARY)
    translated = nexusq._translate_native_error(native)
    assert isinstance(translated, cls), (category, translated)
    assert translated.code == code, (category, translated.code)
    assert CANARY not in str(translated), str(translated)
unknown = nexusq._translate_native_error(
    ValueError("unknown_category", "reworded text " + CANARY)
)
assert isinstance(unknown, InternalError), unknown
assert unknown.code == "internal_error", unknown.code
assert CANARY not in str(unknown), str(unknown)
print("A4 canaries and typed exceptions ok")
