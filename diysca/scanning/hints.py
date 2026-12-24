"""What a finding means for patching, beyond "upgrade the package".

* Kernel packages of a kernel that is not running (old images, headers, kbuild
  left next to the running kernel): apt never upgrades versioned kernel
  packages, it installs new ones. Their findings get status ``inactive``:
  they leave the open lists and counts, and come back when that kernel runs.
* Obsolete packages, offered by none of the host's repos (leftovers of a
  release upgrade): no upgrade will ever fix them, removing them does.
  Their findings get the hint ``obsolete``.
* Packages installed by hand (``dpkg -i some.deb``, ``rpm -i``): offered by none of the host's repos either, but
  not built by the distribution. Removing them is wrong; their own upstream has the updates. Their packages get
  origin ``local`` (findings: hint ``local``), leftovers origin ``leftover``. See :func:`origin`.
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


def repos_complete(repo_status) -> bool:
    """All of the host's (enabled) repos could be read: only then is "no repo offers it" known."""
    states = [st for _r, st, _err, _n in (repo_status or []) if st != "disabled"]
    return bool(states) and all(st == "ok" for st in states)


def obsolete(binaries: list[str], repo_versions: dict, repo_status) -> bool:
    """True when the host's repos could all be read and none of them offers any of the affected binaries.
    A repo that failed or was skipped makes it unknowable: False."""
    if not binaries or not repos_complete(repo_status):
        return False
    return not any(b in repo_versions for b in binaries)


# a distribution release in a package version: 5.36.0-7+deb12u3, 1.2~bpo12+1, 2.1-3.el9, 1.0-1ubuntu0.22.04.1
_RELEASE_MARK = re.compile(r"(?:[+~]deb|bpo|\.el|ubuntu0?\.)(\d+)")


def _distro_built(maintainer: str, distro_domains) -> bool:
    m = re.search(r"@([A-Za-z0-9.-]+)", maintainer or "")
    if not m:
        return False
    dom = m.group(1).lower()
    return any(dom == d or dom.endswith("." + d) for d in distro_domains)


def origin(name: str, version: str, maintainer: str, os_version: str, offered: bool, repos_ok: bool,
           mapped: set[str] | frozenset = frozenset(), distro_domains=()) -> str | None:
    """Where an installed OS package comes from, when it is not from one of the host's repos.

    None: a repo offers it, or the repos could not all be read (unknowable).
    "local": installed by hand from a .deb/.rpm (or listed in ``local_packages``): update it from its upstream.
    "leftover": built by the distribution (its maintainer is a distro address, or the version names an older
    release than the host's), left behind by a release upgrade: remove it."""
    if offered or not repos_ok:
        return None
    if name in mapped:
        return "local"
    m = _RELEASE_MARK.search(version or "")
    major = (os_version or "").split(".")[0]
    if m and major.isdigit() and int(m.group(1)) < int(major):
        return "leftover"
    return "leftover" if _distro_built(maintainer, distro_domains) else "local"
