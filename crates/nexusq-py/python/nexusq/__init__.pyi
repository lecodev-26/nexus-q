from typing import TypedDict

from .exceptions import InternalError as InternalError
from .exceptions import InvalidArgumentError as InvalidArgumentError
from .exceptions import NexusQError as NexusQError
from .exceptions import VaultError as VaultError

__version__: str

class BackendInfo(TypedDict):
    backend: str
    backend_version: str | None
    build_variant: str

def version() -> str: ...
def backend_info() -> BackendInfo: ...

class Vault:
    @classmethod
    def create(
        cls, path: str, password: str | bytes | bytearray, label: str | None = ...
    ) -> Vault: ...
    @property
    def path(self) -> str: ...
    @property
    def format_version(self) -> int: ...
