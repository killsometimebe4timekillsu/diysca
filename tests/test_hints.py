"""Findings that "upgrade the package" does not fix: kernels not running, obsolete packages (scanning/hints.py)."""
from diysca.core import db
from diysca.scanning import hints
from diysca.scanning.collectors import HostFacts, Repo, parse_deb822
from diysca.scanning.correlate import Candidate
from diysca.scanning.scanner import store_results


def test_kernel_token():
    assert hints.kernel_token("6.12.122+deb13-amd64") == "6.12.122+deb13"
    assert hints.kernel_token("7.0.14-36-pve") == "7.0.14-36"
    assert hints.kernel_token("6.12.109+rpt-rpi-v8") == "6.12.109+rpt"
    assert hints.kernel_token("") == ""


def test_kernel_not_running():
    run = "6.12.122+deb13-amd64"
    old = ["linux-headers-6.12.94+deb13-amd64", "linux-headers-6.12.94+deb13-common", "linux-kbuild-6.12.94+deb13"]
    assert hints.kernel_not_running(old, run)
    assert not hints.kernel_not_running(old + ["linux-image-6.12.122+deb13-amd64"], run)  # running one affected too
    assert not hints.kernel_not_running(["linux-image-amd64"], run)                      # meta package
    assert not hints.kernel_not_running(["libc6"], run)
    assert not hints.kernel_not_running(old, "")                                         # unknown running kernel
    # 6.12.12 is not 6.12.122
    assert hints.kernel_not_running(["linux-image-6.12.12+deb13-amd64"], run)
    pve = "7.0.14-36-pve"
    assert hints.kernel_not_running(["proxmox-kernel-7.0.14-33-pve-signed"], pve)
    assert not hints.kernel_not_running(["proxmox-kernel-7.0.14-36-pve-signed"], pve)
    assert hints.kernel_not_running(["proxmox-kernel-7.0.14-3-pve-signed"], pve)


def test_obsolete():
    r = Repo("apt", "https://deb.debian.org/debian", "trixie")
    ok = [(r, "ok", "", 100)]
    assert hints.obsolete(["libperl5.36"], {"libperl5.40": "5.40.1-6"}, ok)
    assert not hints.obsolete(["libperl5.40"], {"libperl5.40": "5.40.1-6"}, ok)
    assert not hints.obsolete(["libperl5.36"], {}, [(r, "error", "timeout", 0)])  # can't tell
    assert not hints.obsolete(["libperl5.36"], {}, [(r, "ok", "", 1), (r, "error", "x", 0)])
    assert hints.obsolete(["libperl5.36"], {}, [(r, "ok", "", 1), (r, "disabled", "", 0)])
    assert not hints.obsolete(["libperl5.36"], {}, [])


def test_deb822_enabled_false():
    text = ("# /etc/apt/sources.list.d/pve-enterprise.sources\nTypes: deb\nURIs: https://enterprise.proxmox.com/debian/pve\n"
            "Suites: trixie\nComponents: pve-enterprise\nEnabled: false\n\n"
            "Types: deb\nURIs: https://pkg.example/debian\nSuites: trixie\nComponents: main\n")
    assert [x.url for x in parse_deb822(text)] == ["https://pkg.example/debian"]


def test_store_marks_findings():
    hid = db.x("INSERT INTO hosts(name,address) VALUES ('h','10.0.0.1')")
    facts = HostFacts(os_id="debian", kernel="6.12.122+deb13-amd64")
    r = Repo("apt", "https://deb.debian.org/debian", "trixie")
    cands = [Candidate("linux", "6.12.94-1", ["linux-image-6.12.94+deb13-amd64"], "CVE-2026-1", fixed_version="6.12.96-1"),
             Candidate("perl", "5.36.0-7", ["libperl5.36"], "CVE-2026-2", fixed_version="5.40.1-6"),
             Candidate("openssl", "3.5.1-1", ["libssl3t64"], "CVE-2026-3", fixed_version="3.5.2-1")]
    store_results(hid, facts, "Debian:13", {"libssl3t64": "3.5.2-1"}, [(r, "ok", "", 3)], cands, [], [])
    f = {x["vuln_id"]: x for x in db.q("SELECT * FROM findings")}
    assert f["CVE-2026-1"]["status"] == "inactive"
    assert f["CVE-2026-2"]["status"] == "open" and f["CVE-2026-2"]["hint"] == "obsolete"
    assert f["CVE-2026-3"]["status"] == "open" and f["CVE-2026-3"]["hint"] is None
    # booting the old kernel makes it count again
    store_results(hid, HostFacts(os_id="debian", kernel="6.12.94+deb13-amd64"), "Debian:13",
                  {"libssl3t64": "3.5.2-1"}, [(r, "ok", "", 3)], cands, [], [])
    assert db.q1("SELECT status FROM findings WHERE vuln_id='CVE-2026-1'")["status"] == "open"
    # the old kernel removed: resolved, not stuck as inactive
    store_results(hid, facts, "Debian:13", {"libssl3t64": "3.5.2-1"}, [(r, "ok", "", 3)], cands[1:], [], [])
    assert db.q1("SELECT status, resolution FROM findings WHERE vuln_id='CVE-2026-1'")["status"] == "resolved"
