"""Packages installed by hand (.deb/.rpm): origin, source link, upstream update check (scanning/upstream.py)."""
import asyncio

import httpx

from diysca.core import db
from diysca.core.config import settings
from diysca.scanning import hints, upstream
from diysca.scanning.collectors import HostFacts, Package, Repo, parse_dpkg, parse_rpm
from diysca.scanning.correlate import Candidate
from diysca.scanning.scanner import store_results
from diysca.ui import package_query, rows

DISTRO = settings.distro_maintainers
OK = [(Repo("apt", "https://pkg.example/debian", "trixie"), "ok", "", 100)]


def test_parse_homepage_maintainer():
    d = parse_dpkg("rockpi-sata\t0.14\tall\t\tinstalled\thttps://github.com/akgnah/rockpi-sata\tRadxa <dev@radxa.com>\n"
                   "bash\t5.2-1\tamd64\t\tinstalled\n")
    assert (d[0].homepage, d[0].maintainer) == ("https://github.com/akgnah/rockpi-sata", "Radxa <dev@radxa.com>")
    assert (d[1].homepage, d[1].maintainer) == ("", "")
    r = parse_rpm("tool\t0\t1.2\t1\tx86_64\ttool-1.2-1.src.rpm\thttps://example.com/tool\tACME\n"
                  "bash\t0\t5.1\t2.el9\tx86_64\tbash-5.1-2.el9.src.rpm\t(none)\t(none)\n")
    assert (r[0].homepage, r[0].maintainer) == ("https://example.com/tool", "ACME")
    assert (r[1].homepage, r[1].maintainer) == ("", "")


def test_origin():
    o = lambda name, ver, maint, offered=False, ok=True, mapped=frozenset(): hints.origin(  # noqa: E731
        name, ver, maint, "13", offered, ok, mapped, DISTRO)
    assert o("rockpi-sata", "0.14", "Radxa <dev@radxa.com>") == "local"
    assert o("alloy", "1.23.0-1", "<x@grafana.com>") == "local"
    assert o("libperl5.36", "5.36.0-7+deb12u3", "Niko Tyni <ntyni@debian.org>") == "leftover"
    assert o("libapt-pkg6.0", "2.6.1", "APT Development Team <deity@lists.debian.org>") == "leftover"
    assert o("oldtool", "1.0-1~deb11u1", "") == "leftover"            # release mark older than the host's
    assert o("pigpio", "1.79-1+rpt1", "Peter Michael Green <plugwash@debian.org>") == "leftover"
    assert o("pigpio", "1.79-1+rpt1", "<plugwash@debian.org>", mapped={"pigpio"}) == "local"  # config says so
    assert o("bash", "5.2-1", "<x@debian.org>", offered=True) is None
    assert o("rockpi-sata", "0.14", "Radxa <dev@radxa.com>", ok=False) is None  # a repo failed: can't tell


def test_resolve(monkeypatch):
    monkeypatch.setattr(settings, "local_packages", [
        {"package": "pigpio", "github": "joan2937/pigpio"},
        {"package": "cuda-keyring", "ignore": True},
        {"package": "vt", "url": "https://v.example/dl/", "regex": r"vt_([0-9.]+)\.deb"},
        {"package": "agent", "forgejo": "https://git.example.com/ops/agent/"}])
    assert upstream.resolve("rockpi-sata", "https://github.com/akgnah/rockpi-sata")["ref"] == "akgnah/rockpi-sata"
    assert upstream.resolve("x", "https://github.com/grafana/alloy.git")["ref"] == "grafana/alloy"
    assert upstream.resolve("pigpio", "http://abyz.co.uk/rpi/pigpio/")["ref"] == "joan2937/pigpio"
    assert upstream.resolve("cuda-keyring", "https://github.com/a/b") is None
    assert upstream.resolve("y", "https://www.raspberrypi.com/") is None
    assert upstream.resolve("vt", "")["kind"] == "url"
    assert upstream.resolve("agent", "")["ref"] == "https://git.example.com/ops/agent"


def test_versions():
    assert upstream.tag_version("v1.24.0") == "1.24.0"
    assert upstream.tag_version("v1.24.0-rc.1") == ""
    assert upstream.tag_version("helm-chart%2F1.17.0") == "" and upstream.tag_version("syntax/v0.1.4") == ""
    assert upstream.tag_version("rockpi-sata-0.16") == "0.16"
    assert upstream.tag_version("release_2_3") == "2.3"
    assert upstream.upstream_part("1:1.23.0-1+rpt1") == "1.23.0"
    assert upstream.upstream_part("0.14") == "0.14"
    assert upstream.newer("0.16", "0.14")
    assert not upstream.newer("1.23.0", "1.23.0-1")
    assert not upstream.newer(None, "1.0")


def _store(hid, pkgs, repo_versions, cands=()):
    facts = HostFacts(os_id="debian", os_version="13", kernel="6.12.1+deb13-amd64")
    facts.packages = pkgs
    store_results(hid, facts, "Debian:13", repo_versions, OK, list(cands), [], [])


def test_store_origin_and_finding_hint():
    hid = db.x("INSERT INTO hosts(name,address) VALUES ('pi','10.0.0.2')")
    pkgs = [Package("rockpi-sata", "0.14", "all", "rockpi-sata", "0.14", "deb", "https://github.com/akgnah/rockpi-sata",
                    "Radxa <dev@radxa.com>"),
            Package("libperl5.36", "5.36.0-7+deb12u3", "arm64", "perl", "5.36.0-7+deb12u3", "deb", "",
                    "Niko Tyni <ntyni@debian.org>"),
            Package("bash", "5.2-1", "arm64", "bash", "5.2-1", "deb", "", "<x@debian.org>")]
    cands = [Candidate("rockpi-sata", "0.14", ["rockpi-sata"], "CVE-2026-10", fixed_version="0.16"),
             Candidate("perl", "5.36.0-7+deb12u3", ["libperl5.36"], "CVE-2026-11", fixed_version="5.40.1-6")]
    _store(hid, pkgs, {"bash": "5.2-1"}, cands)
    o = {r["name"]: r["origin"] for r in db.q("SELECT name, origin FROM packages")}
    assert o == {"rockpi-sata": "local", "libperl5.36": "leftover", "bash": None}
    h = {r["vuln_id"]: r["hint"] for r in db.q("SELECT vuln_id, hint FROM findings")}
    assert h == {"CVE-2026-10": "local", "CVE-2026-11": "obsolete"}
    sql, p = package_query({"origin": "local"})
    assert [r["name"] for r in db.q(sql, p)] == ["rockpi-sata"]
    sql, p = package_query({"origin": "any"})
    assert len(db.q(sql, p)) == 2


def test_check_all_and_annotate(monkeypatch):
    hid = db.x("INSERT INTO hosts(name,address) VALUES ('pi','10.0.0.2')")
    _store(hid, [Package("rockpi-sata", "0.14", "all", "", "", "deb", "https://github.com/akgnah/rockpi-sata", "Radxa <a@radxa.com>"),
                 Package("alloy", "1.23.0-1", "arm64", "", "", "deb", "https://github.com/grafana/alloy", "<a@grafana.com>"),
                 Package("vt", "2.0-1", "arm64", "", "", "deb", "", "Vendor <a@v.example>")], {})
    monkeypatch.setattr(settings, "local_packages", [{"package": "vt", "url": "https://v.example/dl/",
                                                      "regex": r"vt_([0-9.]+)_arm64\.deb"}])
    calls = []

    def atom(ref, *tags):
        return "<feed>" + "".join(f'<entry><link rel="alternate" type="text/html" '
                                  f'href="https://github.com/{ref}/releases/tag/{t}"/></entry>' for t in tags) + "</feed>"

    def handler(req: httpx.Request):
        calls.append(str(req.url))
        assert req.url.host != "api.github.com"  # no GitHub API (ADR-0061)
        if req.url.path == "/akgnah/rockpi-sata/releases.atom":
            return httpx.Response(200, text="<feed></feed>")  # no releases: the tags feed
        if req.url.path == "/akgnah/rockpi-sata/tags.atom":
            return httpx.Response(200, text=atom("akgnah/rockpi-sata", "v0.13", "v0.16", "v0.17-rc1"))
        if req.url.path == "/grafana/alloy/releases.atom":
            return httpx.Response(200, text=atom("grafana/alloy", "v1.23.0", "helm-chart%2F2.0.0", "v1.22.2", "v1.24.0-rc.0"))
        if req.url.host == "v.example":
            return httpx.Response(200, text='<a href="vt_2.0_arm64.deb">x</a> <a href="vt_2.1_arm64.deb">y</a>')
        return httpx.Response(500)

    t = httpx.MockTransport(handler)
    assert asyncio.run(upstream.check_all(transport=t)) == 3
    assert asyncio.run(upstream.check_all(transport=t)) == 0  # fresh for a day
    u = {r["package"]: r["latest"] for r in db.q("SELECT * FROM upstream_versions")}
    assert u == {"rockpi-sata": "0.16", "alloy": "1.23.0", "vt": "2.1"}
    sql, p = package_query({})
    a = {r["name"]: r for r in upstream.annotate(rows(db.q(sql, p)))}
    assert a["rockpi-sata"]["update_available"] and a["rockpi-sata"]["source_url"] == "https://github.com/akgnah/rockpi-sata"
    assert not a["alloy"]["update_available"]
    assert a["vt"]["update_available"] and a["vt"]["source_url"] == "https://v.example/dl/"
    assert all("api.github.com" not in u for u in calls)
    # a failing lookup keeps the last known version and records the error
    asyncio.run(upstream.check_all(transport=httpx.MockTransport(lambda r: httpx.Response(503)), force=True))
    r = db.q1("SELECT latest, error FROM upstream_versions WHERE package='alloy'")
    assert r["latest"] == "1.23.0" and r["error"]


def test_api_filter(monkeypatch):
    from fastapi.testclient import TestClient
    from diysca.web import app
    hid = db.x("INSERT INTO hosts(name,address) VALUES ('pi','10.0.0.2')")
    _store(hid, [Package("rockpi-sata", "0.14", "all", "", "", "deb", "https://github.com/akgnah/rockpi-sata", "Radxa <a@radxa.com>"),
                 Package("bash", "5.2-1", "arm64", "", "", "deb", "", "<x@debian.org>")], {"bash": "5.2-1"})
    db.x("INSERT INTO upstream_versions(package,kind,ref,url,latest,checked_at) VALUES "
         "('rockpi-sata','github','akgnah/rockpi-sata','https://github.com/akgnah/rockpi-sata','0.16',?)", (db.now(),))
    monkeypatch.setattr(settings, "api_tokens", {"ci": {"token": "t1", "role": "viewer"}})
    monkeypatch.setattr(settings, "allow_no_login", True)
    c = TestClient(app)
    r = c.get("/api/packages", params={"update": "1"}, headers={"Authorization": "Bearer t1"})
    assert r.status_code == 200, r.text
    assert [(x["name"], x["upstream_latest"]) for x in r.json()] == [("rockpi-sata", "0.16")]
    page = c.get("/packages", params={"origin": "local"}).text
    assert "installed by hand" in page and "upstream 0.16" in page


def test_forgejo_releases(monkeypatch):
    monkeypatch.setattr(settings, "local_packages", [{"package": "agent", "forgejo": "https://git.example.com/ops/agent"}])
    hid = db.x("INSERT INTO hosts(name,address) VALUES ('h','10.0.0.3')")
    _store(hid, [Package("agent", "1.0-1", "amd64", "", "", "deb", "", "Ops <ops@example.com>")], {})

    def handler(req):
        if req.url.path == "/api/v1/repos/ops/agent/releases":
            return httpx.Response(200, json=[{"tag_name": "v1.3.0-rc1", "prerelease": True}, {"tag_name": "v1.2.0"}])
        return httpx.Response(404)

    asyncio.run(upstream.check_all(transport=httpx.MockTransport(handler)))
    assert db.q1("SELECT latest FROM upstream_versions WHERE package='agent'")["latest"] == "1.2.0"
