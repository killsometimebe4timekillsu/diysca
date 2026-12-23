"""What a finding means for patching, beyond "upgrade the package".

* Kernel packages of a kernel that is not running (old images, headers, kbuild
  left next to the running kernel): apt never upgrades versioned kernel
  packages, it installs new ones. Their findings get status ``inactive``:
  they leave the open lists and counts, and come back when that kernel runs.
* Obsolete packages, offered by none of the host's repos (leftovers of a
  release upgrade): no upgrade will ever fix them, removing them does.
  Their findings get the hint ``obsolete``.
* Language packages and binaries built from Go/Rust/... (``ecosystem`` set)
  are fixed by a new upstream release of what bundles them, not by the OS;
  the UI labels them from the ecosystem.
"""
from __future__ import annotations

import re

# versioned kernel packages: Debian/Ubuntu/Raspberry Pi and Proxmox
_KERNEL_PKG = re.compile(r"^(linux-(image|headers|modules|modules-extra|kbuild|tools)|proxmox-kernel|pve-kernel)-(\d+\.\d+[^ ]*)$")
_KERNEL_TOKEN = re.compile(r"^(\d+\.\d+(?:\.\d+)?(?:[-+][0-9a-z]+)?)")


def kernel_token(kernel: str) -> str:
    """The version part of `uname -r` that the kernel's package names carry:
    6.12.122+deb13-amd64 -> 6.12.122+deb13, 7.0.14-36-pve -> 7.0.14-36, 6.12.109+rpt-rpi-v8 -> 6.12.109+rpt."""
    m = _KERNEL_TOKEN.match(kernel or "")
    return m.group(1) if m else ""


def _carries(name: str, token: str) -> bool:
    i = name.find(token)
    while i >= 0:
        end = i + len(token)
        if name[i - 1] == "-" and (end == len(name) or not name[end].isalnum()):
            return True
        i = name.find(token, i + 1)
    return False


def kernel_not_running(binaries: list[str], kernel: str) -> bool:
    """True when every affected binary is a versioned kernel package and none belongs to the running kernel.
    Unknown running kernel, meta packages (linux-image-amd64) or any other binary: False."""
    token = kernel_token(kernel)
    if not token or not binaries:
        return False
    if not all(_KERNEL_PKG.match(b) for b in binaries):
        return False
    return not any(_carries(b, token) for b in binaries)


def obsolete(binaries: list[str], repo_versions: dict, repo_status) -> bool:
    """True when the host's repos could all be read and none of them offers any of the affected binaries.
    A repo that failed or was skipped makes it unknowable: False."""
    if not binaries or not repo_status:
        return False
    states = [st for _r, st, _err, _n in repo_status if st != "disabled"]
    if not states or any(st != "ok" for st in states):
        return False
    return not any(b in repo_versions for b in binaries)
