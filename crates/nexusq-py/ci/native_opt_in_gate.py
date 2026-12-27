"""Native opt-in identification gate."""

import nexusq

info = nexusq.backend_info()
assert info == {
    "backend": "native",
    "backend_version": None,
    "build_variant": "native-opt-in",
}, info
print("native opt-in identification ok", info)
