"""Packaging gate: installed wheel metadata, version, stubs, backend."""

import importlib.metadata
import pathlib
import re

import nexusq
from packaging.version import Version

metadata_version = importlib.metadata.version("nexusq")
workspace = pathlib.Path("Cargo.toml").read_text()
match = re.search(
    r'\[workspace\.package\][^\[]*?version = "([^"]+)"', workspace, re.S
)
assert match is not None
workspace_version = match.group(1)
assert Version(metadata_version) == Version(nexusq.__version__), (
    metadata_version,
    nexusq.__version__,
)
assert Version(metadata_version) == Version(workspace_version), (
    metadata_version,
    workspace_version,
)
assert nexusq.version() == nexusq.__version__

pkg = pathlib.Path(nexusq.__file__).parent
for name in ["py.typed", "__init__.pyi", "exceptions.pyi"]:
    assert (pkg / name).is_file(), f"missing {name} in installed package"

info = nexusq.backend_info()
assert info == {
    "backend": "rustcrypto",
    "backend_version": None,
    "build_variant": "official",
}, info
print("packaging gate ok", metadata_version, info)
