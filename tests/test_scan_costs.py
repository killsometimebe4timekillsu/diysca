"""What keeps scans fast and small: incremental bulk loads, batched lookups, several commands over one connection."""
import asyncio
import json
import zipfile

import asyncssh
import pytest

from diysca.core import db
from diysca.core.config import settings
from diysca.scanning import feeds, repos, transport


def _rec(vid, *entries, **kw):
    return {"id": vid, "modified": "2026-12-01T00:00:00Z", **kw,
            "affected": [{"package": {"ecosystem": e, "name": n},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": f}]}],
                          "ecosystem_specific": {"binaries": [{"x": "1"}], "urgency": "high"}} for e, n, f in entries]}


def _zip(path, recs):
    with zipfile.ZipFile(path, "w") as z:
        for r in recs:
            z.writestr(r["id"] + ".json", r if isinstance(r, str) else json.dumps(r))
    return path


def _rows(eco):
    return {(r["package"], r["id"]): json.loads(r["raw"])
            for r in db.q("SELECT package, id, raw FROM osv_bulk WHERE ecosystem=?", (eco,))}


def test_reload_reads_only_changed_advisories(monkeypatch, tmp_path):
    z = tmp_path / "all.zip"
    d12, d13 = "Debian:12", "Debian:13"
    a, b, c = _rec("A", (d12, "curl", "1"), (d13, "curl", "2")), _rec("B", (d12, "bash", "1")), _rec("C", (d13, "zip", "1"))
    got = feeds.BulkOSVClient._load_zip([d12, d13], _zip(z, [a, b, c]))
    assert (got[d12][0], got[d13][0]) == (2, 2) and got[d12][1] == "2026-12-01T00:00:00Z"
    entry = _rows(d12)[("curl", "A")]["affected"]
    assert [e["package"]["ecosystem"] for e in entry] == [d12]  # the other release's entry is not kept
    assert entry[0]["ecosystem_specific"] == {"urgency": "high"}

    read = []
    real = feeds._advisory
    monkeypatch.setattr(feeds, "_advisory", lambda raw, ecos: read.append(json.loads(raw)["id"]) or real(raw, ecos))
    a2 = _rec("A", (d12, "wget", "9"))  # now names another package, and no longer Debian 13
    got = feeds.BulkOSVClient._load_zip([d12, d13], _zip(z, [a2, c]))  # and B is withdrawn from the export
    assert read == ["A"]
    assert set(_rows(d12)) == {("wget", "A")} and set(_rows(d13)) == {("zip", "C")}
    assert (got[d12][0], got[d13][0]) == (1, 1)
    feeds.BulkOSVClient._load_zip([d12], z, True)
    assert read == ["A", "A", "C"]  # forced: everything


def test_first_load_after_an_upgrade_drops_what_the_old_version_left(tmp_path):
    db.x("INSERT INTO osv_bulk VALUES ('npm', 'gone', 'OLD-1', '{}')")
    feeds.BulkOSVClient._load_zip(["npm"], _zip(tmp_path / "z.zip", [_rec("N", ("npm", "left-pad", "2"))]))
    assert set(_rows("npm")) == {("left-pad", "N")}


def test_a_failed_write_fails_the_load(monkeypatch, tmp_path):
    def broken(files, rows):
        raise RuntimeError("disk full")
    monkeypatch.setattr(feeds._BulkBatch, "_write", staticmethod(broken))
    with pytest.raises(RuntimeError, match="disk full"):
        feeds.BulkOSVClient._load_zip(["npm"], _zip(tmp_path / "z.zip", [_rec("N", ("npm", "x", "2"))]))


def test_ubuntu_pro_and_other_releases_in_use_load_in_one_pass(monkeypatch):
    db.x("INSERT INTO hosts(name, ecosystem) VALUES ('old', 'Ubuntu:22.04:LTS'), ('deb', 'Debian:12')")
    monkeypatch.setattr(settings, "ubuntu_pro_advisories", True)
    assert feeds._same_zip_ecosystems("Ubuntu:24.04:LTS") == [
        "Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:Pro:22.04:LTS"]
    assert feeds._same_zip_ecosystems("npm") == ["npm"]


def test_advisory_keeps_red_hat_variants_and_unusual_json():
    raw = json.dumps(_rec("R", ("Red Hat:enterprise_linux:9::appstream", "a", "1"),
                          ("Red Hat:enterprise_linux:8::baseos", "b", "1"))).encode()
    v = feeds._advisory(raw, ["Red Hat:enterprise_linux:9::baseos"])
    assert [a["package"]["name"] for a in v["affected"]] == ["a"]
    assert feeds._advisory(b'{"id": "X", "affected": null}', ["Debian:12"]) == {"id": "X", "affected": None}
    assert feeds._advisory(b'{"id": "X", "score": NaN}', ["npm"])["id"] == "X"


def test_fetch_vulns_uses_the_cache_and_survives_a_dead_feed():
    class Client:
        asked, dead = [], False

        async def get_vuln(self, vid):
            self.asked.append(vid)
            if self.dead:
                raise RuntimeError("down")
            return _rec(vid, ("Debian:12", "linux", "2"), ("Debian:12", "other", "2")) if vid != "none" else {}
    c = Client()
    got = asyncio.run(feeds.fetch_vulns(c, {"V1", "V2", "none"}, {"linux"}))
    assert set(got) == {"V1", "V2"} and [a["package"]["name"] for a in got["V1"]["affected"]] == ["linux"]
    c.asked.clear()
    got = asyncio.run(feeds.fetch_vulns(c, {"V1"}))
    assert c.asked == [] and len(got["V1"]["affected"]) == 2  # the cache holds the whole record
    db.x("UPDATE vulns SET fetched_at='2020-01-01T00:00:00+00:00'")
    c.dead = True
    assert set(asyncio.run(feeds.fetch_vulns(c, {"V1", "V9"}))) == {"V1"}


def test_apt_index_parser_reads_bytes_and_text():
    text = "Package: a\nVersion: 1\n\nPackage: a\nVersion: 2\nSource: s (3)\nDescription: Version: 9\n \n\nPackage: b\nVersion: 1"
    want = {"a": ("2", "s"), "b": ("1", "b")}
    assert repos.parse_apt_packages(text) == want == repos.parse_apt_packages(text.encode())


class _Conn:
    """An sshd with MaxSessions 1."""

    open = most = 0
    closed = False

    async def run(self, cmd, **_):
        if self.open:
            raise asyncssh.ChannelOpenError(1, "open failed")
        self.open += 1
        try:
            await asyncio.sleep(30 if cmd == "hang" else 0.05)
        finally:
            self.open -= 1
        return type("R", (), {"exit_status": 0, "stdout": cmd, "stderr": ""})()

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


def _ssh(monkeypatch, conn):
    async def connect(self):
        self.conn = conn
    monkeypatch.setattr(transport.SSHTransport, "connect", connect)
    return transport.SSHTransport("h")


def test_commands_wait_when_sshd_allows_one_session(monkeypatch):
    t = _ssh(monkeypatch, _Conn())

    async def go():
        return await asyncio.gather(t.run("a"), t.run("b"), t.run("c"))
    assert asyncio.run(go()) == ["a", "b", "c"]


def test_a_timeout_leaves_the_connection_to_the_other_commands(monkeypatch):
    conn = _Conn()
    monkeypatch.setattr(_Conn, "open", property(lambda s: 0, lambda s, v: None))
    t = _ssh(monkeypatch, conn)

    async def go():
        async def slow():
            await asyncio.sleep(0)
            t._active += 1  # another command is running
            try:
                with pytest.raises(RuntimeError, match="timed out"):
                    await t.run("hang", timeout=0.05)
            finally:
                t._active -= 1
        await slow()
        assert not conn.closed
        with pytest.raises(RuntimeError, match="timed out"):
            await t.run("hang", timeout=0.05)
        assert conn.closed
    asyncio.run(go())
