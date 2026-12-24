"""Public vulnerability sources.

* OSV.dev  - primary source. Aggregates the Debian, Ubuntu, Alpine,
             AlmaLinux, Rocky, SUSE/openSUSE, Red Hat security trackers with
             exact affected/fixed versions per distro release.
* NVD      - CVSS scores/descriptions for CVEs the distro feed didn't score.
* CISA KEV - "known exploited" flag.
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import re
import shutil
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import httpx
import msgspec

from diysca.core import db
from diysca.core.config import settings

log = logging.getLogger(__name__)

SEVERITY_ORDER = ["UNKNOWN", "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
CVE_RE = re.compile(r"^CVE-\d{4}-\d+$")


def sev_rank(s: str | None) -> int:
    s = (s or "UNKNOWN").upper()
    if s in ("MODERATE",):
        s = "MEDIUM"
    if s in ("IMPORTANT",):
        s = "HIGH"
    if s in ("NEGLIGIBLE", "UNIMPORTANT"):
        s = "LOW"
    return SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 0


def norm_sev(s: str | None) -> str:
    return SEVERITY_ORDER[sev_rank(s)]


def score_to_sev(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score == 0:
        return "NONE"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


# ---------------------------------------------------------------- CVSS v3
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0}, "I": {"H": 0.56, "L": 0.22, "N": 0}, "A": {"H": 0.56, "L": 0.22, "N": 0},
}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
        if impact <= 0:
            return 0.0
        if scope_changed:
            return _roundup(min(1.08 * (impact + expl), 10))
        return _roundup(min(impact + expl, 10))
    except Exception:
        return None


def vuln_severity(v: dict) -> tuple[float | None, str, str]:
    """(score, label, vector) from an OSV record."""
    score, label, vector = None, "UNKNOWN", ""
    for s in v.get("severity") or []:
        t, val = s.get("type", ""), str(s.get("score", ""))
        if t == "CVSS_V3" and val.startswith("CVSS:3"):
            sc = cvss3_base_score(val)
            if sc is not None and (score is None or sc > score):
                score, vector = sc, val
        elif t in ("Ubuntu", "Debian") or not val.startswith("CVSS"):
            if sev_rank(val) > sev_rank(label):
                label = norm_sev(val)
    if score is not None:
        label = score_to_sev(score)
    ds = v.get("database_specific") or {}
    if score is None and isinstance(ds.get("cvss_score"), (int, float)):
        score = float(ds["cvss_score"])  # custom sources may give a bare score
        label = score_to_sev(score)
    if label == "UNKNOWN" and isinstance(ds.get("severity"), str):
        label = norm_sev(ds["severity"])
    for a in v.get("affected") or []:
        eco_s, db_s = a.get("ecosystem_specific") or {}, a.get("database_specific") or {}
        es = eco_s.get("severity") or eco_s.get("ubuntu_priority") or eco_s.get("urgency") or db_s.get("severity")
        if label == "UNKNOWN" and isinstance(es, str):
            label = norm_sev(es)
    return score, label, vector


def vuln_cves(v: dict) -> list[str]:
    ids = [v["id"]] + list(v.get("aliases") or []) + list(v.get("upstream") or []) + list(v.get("related") or [])
    cves = []
    for i in ids:
        m = re.search(r"CVE-\d{4}-\d+", i)
        if m and m.group(0) not in cves:
            cves.append(m.group(0))
    return cves


# --------------------------------------------------------- ecosystems
def osv_ecosystem(os_id: str, version: str, pretty: str = "") -> str | None:
    os_id = (os_id or "").lower()
    major = (version or "").split(".")[0]
    if os_id == "debian" and major:
        return f"Debian:{major}"
    if os_id == "ubuntu" and version:
        lts = version.endswith(".04") and int(version.split(".")[0]) % 2 == 0
        return f"Ubuntu:{version}:LTS" if lts else f"Ubuntu:{version}"
    if os_id == "alpine" and version:
        return "Alpine:v" + ".".join(version.split(".")[:2])
    if os_id == "rocky" and major:
        return f"Rocky Linux:{major}"
    if os_id == "almalinux" and major:
        return f"AlmaLinux:{major}"
    if os_id in ("opensuse-leap",) and version:
        return f"openSUSE:Leap {version}"
    if os_id in ("sles", "sled", "sles_sap") and version:
        v = version.split(".")
        if int(v[0]) >= 16:  # SLE 16+: "SUSE:Linux Enterprise Server 16.0"
            return f"SUSE:Linux Enterprise Server {v[0]}.{v[1] if len(v) > 1 else 0}"
        return f"SUSE:Linux Enterprise Server {v[0]}" + (f" SP{v[1]}" if len(v) > 1 and v[1] != "0" else "")
    if os_id in ("rhel", "centos") and major:
        if int(major) >= 10:  # RHEL 10 advisories are per minor release: "Red Hat:enterprise_linux:10.1"
            return f"Red Hat:enterprise_linux:{version if '.' in version else major}"
        return f"Red Hat:enterprise_linux:{major}::baseos"
    if os_id == "mageia" and major:
        return f"Mageia:{major}"
    return None


# ----------------------------------------------------------------- OSV
class OSVClient:
    def __init__(self, base: str | None = None):
        self.base = (base or settings.osv_url).rstrip("/")
        self.client = httpx.AsyncClient(timeout=settings.http_timeout, verify=settings.http_proxy_ca or True)

    async def close(self):
        await self.client.aclose()

    async def _post(self, path, body, tries=4):
        for i in range(tries):
            try:
                r = await self.client.post(self.base + path, json=body)
                if r.status_code == 200:
                    return r.json()
                if r.status_code < 500 and r.status_code != 429:
                    raise RuntimeError(f"OSV {path}: HTTP {r.status_code} {r.text[:200]}")
            except httpx.TransportError:
                if i == tries - 1:
                    raise
            await asyncio.sleep(2 ** i)
        raise RuntimeError(f"OSV {path}: giving up")

    async def query_ids(self, queries: list[dict]) -> list[list[str]]:
        """queries: [{'package': {'name','ecosystem'}, 'version'}] -> list of vuln ids per query."""
        results: list[list[str]] = []
        for i in range(0, len(queries), 1000):
            chunk = queries[i:i + 1000]
            data = await self._post("/v1/querybatch", {"queries": chunk})
            for q, res in zip(chunk, data.get("results", [])):
                ids = [v["id"] for v in res.get("vulns") or []]
                token = res.get("next_page_token")
                while token:  # rare: >1000 vulns for one package version
                    more = await self._post("/v1/query", {**q, "page_token": token})
                    ids += [v["id"] for v in more.get("vulns") or []]
                    token = more.get("next_page_token")
                results.append(ids)
        return results

    async def get_vuln(self, vid: str) -> dict:
        for i in range(4):
            r = await self.client.get(f"{self.base}/v1/vulns/{vid}")
            if r.status_code == 200:
                return r.json()
            if r.status_code == 404:
                return {}
            await asyncio.sleep(2 ** i)
        raise RuntimeError(f"OSV vuln {vid}: HTTP {r.status_code}")


def store_vulns(vulns: list[dict]):
    rows = []
    for v in vulns:
        if not v.get("id"):
            continue
        score, label, vector = vuln_severity(v)
        cves = vuln_cves(v)
        refs = [r.get("url") for r in v.get("references") or [] if r.get("url")][:20]
        rows.append((v["id"], cves[0] if cves else None, json.dumps(cves), (v.get("summary") or "")[:500],
                     (v.get("details") or "")[:4000], score, label, vector, v.get("published"), v.get("modified"),
                     json.dumps(refs), json.dumps(v), db.now()))
    if not rows:
        return
    with db.tx() as c:
        c.executemany("""INSERT INTO vulns(id,cve,aliases,summary,details,cvss_score,severity,cvss_vector,published,modified,refs,raw,fetched_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET cve=excluded.cve, aliases=excluded.aliases, summary=excluded.summary,
              details=excluded.details, cvss_score=COALESCE(excluded.cvss_score, vulns.cvss_score),
              severity=CASE WHEN excluded.severity='UNKNOWN' THEN vulns.severity ELSE excluded.severity END,
              cvss_vector=excluded.cvss_vector, published=excluded.published, modified=excluded.modified,
              refs=excluded.refs, raw=excluded.raw, fetched_at=excluded.fetched_at""", rows)


def cached_vulns(ids: list[str], names: set[str] | None = None, stale: bool = False) -> dict[str, dict]:
    """Records from earlier scans, unless they are older than vuln_cache_hours (stale: at any age)."""
    out = {}
    oldest = datetime.now(timezone.utc) - timedelta(hours=settings.vuln_cache_hours)
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        for r in db.q(f"SELECT id, raw, fetched_at FROM vulns WHERE id IN ({','.join('?' * len(part))})", part):
            try:
                fresh = datetime.fromisoformat(r["fetched_at"]) >= oldest
            except (TypeError, ValueError):
                fresh = False
            if fresh or stale:
                out[r["id"]] = _only(json.loads(r["raw"]), names)
    return out


def _only(v: dict, names: set[str] | None) -> dict:
    if names is not None:
        v["affected"] = [a for a in v.get("affected") or [] if a.get("package", {}).get("name") in names]
    return v


async def fetch_vulns(client: OSVClient, ids: set[str], names: set[str] | None = None) -> dict[str, dict]:
    """names: keep only the `affected` entries of these packages. A kernel CVE has one for each of a hundred kernel
    packages, which adds up to hundreds of MB for one system."""
    # database work in batches and off the event loop, so the UI keeps answering
    out = await asyncio.to_thread(cached_vulns, sorted(ids), names)
    missing = sorted(ids - out.keys())
    sem = asyncio.Semaphore(16)

    async def one(vid):
        async with sem:
            try:
                return await client.get_vuln(vid)
            except Exception:
                return None

    for i in range(0, len(missing), 200):
        part = missing[i:i + 200]
        got = dict(zip(part, await asyncio.gather(*(one(v) for v in part))))
        await asyncio.to_thread(store_vulns, [v for v in got.values() if v])
        failed = [vid for vid, v in got.items() if v is None]
        if failed:  # stale cache beats nothing
            got.update(await asyncio.to_thread(cached_vulns, failed, names, True))
        out.update({vid: _only(v, names) for vid, v in got.items() if v})
    return out


# ----------------------------------------------------------------- NVD
def nvd_pending(host_ids: list[int] | None = None, limit: int = 200) -> list[str]:
    """Open CVEs not looked up at NVD yet: the given systems' first, then those without a severity."""
    in_hosts = "0"
    p: list = []
    if host_ids:
        in_hosts = f"CASE WHEN f.host_id IN ({','.join('?' * len(host_ids))}) THEN 0 ELSE 2 END"
        p = [int(i) for i in host_ids]
    rows = db.q(f"""SELECT f.cve, MIN({in_hosts} + CASE WHEN f.severity IS NULL OR f.severity='UNKNOWN' THEN 0 ELSE 1 END) prio
                    FROM findings f LEFT JOIN nvd_cache n ON n.cve=f.cve
                    WHERE f.cve IS NOT NULL AND f.status='open' AND n.cve IS NULL
                    GROUP BY f.cve ORDER BY prio, f.cve LIMIT ?""", p + [limit])
    return [r["cve"] for r in rows]


async def nvd_enrich(limit: int = 200, host_ids: list[int] | None = None, budget: float | None = None) -> int:
    """Fill CVSS and descriptions from NVD for CVEs where the distro feed gave none.

    Respects the NVD rate limits (about 5 requests per 30 s without an API key) and stops after a time budget,
    so a run never takes long; the next scan continues where it stopped. The given systems' CVEs go first."""
    if not settings.nvd_enabled:
        return 0
    cves = nvd_pending(host_ids, limit)
    if not cves:
        return 0
    if budget is None:
        budget = settings.nvd_budget_seconds or (600 if settings.nvd_api_key else 90)
    deadline = asyncio.get_running_loop().time() + budget
    rows = [{"cve": c} for c in cves]
    delay = 0.7 if settings.nvd_api_key else 6.5
    errors, stop = 0, ""
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    n = 0
    async with httpx.AsyncClient(timeout=settings.http_timeout, headers=headers,
                                 verify=settings.http_proxy_ca or True) as c:
        for r in rows:
            cve = r["cve"]
            try:
                resp = await c.get(settings.nvd_url, params={"cveId": cve})
                if resp.status_code == 200:
                    items = resp.json().get("vulnerabilities") or []
                    score = sev = vector = desc = None
                    if items:
                        cv = items[0]["cve"]
                        desc = next((d["value"] for d in cv.get("descriptions", []) if d.get("lang") == "en"), "")
                        metrics = cv.get("metrics", {})
                        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                            if metrics.get(key):
                                d = metrics[key][0]["cvssData"]
                                score, vector = d.get("baseScore"), d.get("vectorString")
                                sev = d.get("baseSeverity") or metrics[key][0].get("baseSeverity") or score_to_sev(score)
                                break
                    db.x("""INSERT INTO nvd_cache VALUES (?,?,?,?,?,?) ON CONFLICT(cve) DO UPDATE SET score=excluded.score,
                            severity=excluded.severity, vector=excluded.vector, description=excluded.description,
                            fetched_at=excluded.fetched_at""",
                         (cve, score, norm_sev(sev) if sev else "UNKNOWN", vector, desc, db.now()))
                    n += 1
                elif resp.status_code in (403, 429):
                    stop = f"rate limited (HTTP {resp.status_code})"
                    break  # the next run continues
                elif resp.status_code >= 500:
                    errors += 1
                    if errors >= 2:  # NVD is having a bad time: don't spend the budget waiting on it
                        stop = f"NVD unavailable (HTTP {resp.status_code})"
                        break
            except httpx.HTTPError as e:
                stop = f"connection error ({type(e).__name__})"
                break
            if asyncio.get_running_loop().time() + delay > deadline:
                stop = f"time budget ({budget:.0f} s) used"
                break
            await asyncio.sleep(delay)
    apply_enrichment()
    left = len(nvd_pending(limit=100000))
    if stop or left:
        db.event("feed", f"NVD: {n} CVEs enriched, {left} still pending" + (f", stopped: {stop}" if stop else "")
                 + ("" if settings.nvd_api_key or not left else "; an NVD API key (nvd_api_key) makes this ~10x faster, see docs/nvd-api-key.md"))
    return n


def apply_enrichment():
    """Use NVD/KEV data on findings that lack a distro severity."""
    db.x("""UPDATE findings SET
              cvss_score = COALESCE(cvss_score, (SELECT score FROM nvd_cache n WHERE n.cve=findings.cve)),
              severity = CASE WHEN severity IS NULL OR severity='UNKNOWN'
                         THEN COALESCE((SELECT severity FROM nvd_cache n WHERE n.cve=findings.cve), 'UNKNOWN')
                         ELSE severity END,
              kev = CASE WHEN EXISTS(SELECT 1 FROM kev k WHERE k.cve=findings.cve) THEN 1 ELSE 0 END,
              epss = (SELECT score FROM epss e WHERE e.cve=findings.cve)""")


# ----------------------------------------------------------------- KEV
_kev_loaded = 0.0


async def refresh_kev(force=False) -> int:
    global _kev_loaded
    if not settings.kev_enabled or (not force and time.time() - _kev_loaded < 86400):
        return 0
    try:
        async with httpx.AsyncClient(timeout=settings.http_timeout, verify=settings.http_proxy_ca or True) as c:
            r = await c.get(settings.kev_url)
            r.raise_for_status()
            items = r.json().get("vulnerabilities", [])
    except Exception as e:
        db.event("feed", f"KEV refresh failed: {e}")
        return 0
    with db.tx() as c:
        c.execute("DELETE FROM kev")
        c.executemany("INSERT INTO kev VALUES (?,?,?,?,?) ON CONFLICT(cve) DO NOTHING",
                      [(i["cveID"], i.get("vulnerabilityName"), i.get("dateAdded"), i.get("dueDate"),
                        i.get("knownRansomwareCampaignUse")) for i in items])
    _kev_loaded = time.time()
    return len(items)


# ------------------------------------------------------- OSV bulk mirror
LANG_ECOSYSTEMS = {"PyPI", "npm", "RubyGems", "Maven", "Packagist", "crates.io", "Go"}


def rh_prefix(eco: str) -> str:
    """Red Hat:enterprise_linux:10.1 / Red Hat:enterprise_linux:9::baseos -> Red Hat:enterprise_linux:<major>"""
    parts = eco.split(":")
    return ":".join(parts[:2] + [parts[2].split(".")[0]]) if len(parts) >= 3 else eco


def eco_matches(aff_eco: str, eco: str) -> bool:
    if aff_eco == eco:
        return True
    if eco.startswith("Red Hat:"):
        p = rh_prefix(eco)
        return aff_eco == p or (aff_eco.startswith(p) and aff_eco[len(p)] in ":.")
    return False


def eco_pkg_type(eco: str) -> str:
    if eco in LANG_ECOSYSTEMS:
        return eco
    if eco.startswith(("Debian", "Ubuntu")):
        return "deb"
    if eco.startswith("Alpine"):
        return "apk"
    return "rpm"


_KEEP = ("id", "aliases", "upstream", "related", "summary", "severity", "published", "modified", "withdrawn",
         "database_specific", "references")
_RECORD = msgspec.json.Decoder(dict[str, msgspec.Raw])
_ENTRIES = msgspec.json.Decoder(list[msgspec.Raw])


def _trim(v: dict, affected: list[dict]) -> dict:
    keep = {k: v.get(k) for k in _KEEP if v.get(k)}
    keep["details"] = (v.get("details") or "")[:2000]
    keep["references"] = (keep.get("references") or [])[:10]
    slim = []
    for a in affected:
        a = dict(a)
        if isinstance(a.get("ecosystem_specific"), dict):
            a["ecosystem_specific"] = {k: x for k, x in a["ecosystem_specific"].items() if k != "binaries"}
        slim.append(a)
    keep["affected"] = slim
    return keep


STALE_DAYS = 14  # an OS or language feed whose newest change is older than this is out of date


class _BulkBatch:
    """Advisories on their way into osv_bulk, written every few MB.

    `with` it: a thread writes one batch while the next one is read. Never more than two are in memory."""

    MAX_BYTES = 8_000_000
    MAX_ADVISORIES = 2000

    def __init__(self):
        self.files, self.rows, self.size = [], [], 0
        self._writer = ThreadPoolExecutor(1, thread_name_prefix="osv-bulk")
        self._writing = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, *_):
        try:
            if exc_type is None:
                self.flush()
                self._wait()
        finally:
            self._writer.shutdown()

    def _wait(self):
        if self._writing is not None:
            self._writing.result()  # raises what the write raised

    def add(self, eco: str, vid: str, crc: int, v: dict):
        by_pkg: dict[str, list] = {}
        for a in v.get("affected") or []:
            pk = a.get("package") or {}
            if eco_matches(pk.get("ecosystem", ""), eco):
                name = pk.get("name") or ""
                if eco == "PyPI":
                    name = re.sub(r"[-_.]+", "-", name).lower()
                if name:
                    by_pkg.setdefault(name, []).append(a)
        for name, affs in by_pkg.items():
            raw = json.dumps(_trim(v, affs))
            self.rows.append((eco, name, vid, raw))
            self.size += len(raw)
        self.files.append((eco, vid, crc, str(v.get("modified") or "") if by_pkg else ""))
        if self.size >= self.MAX_BYTES or len(self.files) >= self.MAX_ADVISORIES:
            self.flush()

    def flush(self):
        if self.files:
            self._wait()
            self._writing = self._writer.submit(self._write, self.files, self.rows)
            self.files, self.rows, self.size = [], [], 0

    @staticmethod
    def _write(files: list, rows: list):
        with db.tx() as c:
            c.executemany("DELETE FROM osv_bulk WHERE ecosystem=? AND id=?", [f[:2] for f in files])
            c.executemany("INSERT INTO osv_bulk VALUES (?,?,?,?) ON CONFLICT(ecosystem, package, id) DO NOTHING", rows)
            c.executemany("""INSERT INTO osv_bulk_files VALUES (?,?,?,?) ON CONFLICT(ecosystem, id) DO UPDATE SET
                             crc=excluded.crc, modified=excluded.modified""", files)


def _parse_ts(s: str) -> datetime:
    d = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00")))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _same_zip_ecosystems(eco: str) -> list[str]:
    """Ecosystems to load together with `eco`, because they come out of the same zip: Ubuntu's Pro advisories, and
    the other releases of the distro that are in use. One pass over the zip then serves all of them."""
    from diysca.scanning.correlate import pro_ecosystem
    ecos = [eco]
    if ":" in eco:
        ecos += [r["ecosystem"] for r in db.q("SELECT DISTINCT ecosystem FROM hosts WHERE ecosystem LIKE ? ORDER BY 1",
                                              (eco.split(":")[0] + ":%",))]
    return list(dict.fromkeys(e for x in ecos for e in (x, pro_ecosystem(x)) if e))


def _advisory(raw: bytes, ecos: list[str]) -> dict:
    """An OSV record with only the `affected` entries that can belong to one of `ecos`.

    A record of a distro names every release and every binary package, megabytes for one kernel CVE. The entries
    of other releases are skipped as bytes and never become Python objects."""
    try:
        if not any(":" in e for e in ecos):  # npm, PyPI, ...: small records, all of them wanted
            return msgspec.json.decode(raw)
        parts = _RECORD.decode(raw)
        affected = _ENTRIES.decode(parts.pop("affected")) if "affected" in parts else []
    except (msgspec.MsgspecError, UnicodeDecodeError):  # not a list, null, unusual JSON: the lenient way
        return json.loads(raw)
    marks = [rh_prefix(e).encode() if e.startswith("Red Hat:") else e.encode() for e in ecos]
    v = {k: json.loads(bytes(x)) for k, x in parts.items() if k in _KEEP or k == "details"}
    v["affected"] = [msgspec.json.decode(e) for e in map(bytes, affected) if any(m in e for m in marks)]
    return v


_loop_locks: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


def _zip_lock(name: str) -> asyncio.Lock:
    """One load per zip at a time, also when several scans (each with its own client) start together."""
    return _loop_locks.setdefault(asyncio.get_running_loop(), {}).setdefault(name, asyncio.Lock())


class BulkOSVClient:
    """OSV data mirrored from the public GCS bucket, matched locally.

    One zip per ecosystem (Debian/all.zip holds every Debian release). Good for
    air-gapped scanners: point osv_bulk_url at your own mirror of it.
    """

    local_match = True  # versions are matched here, not by the OSV server

    def __init__(self, base: str | None = None):
        self.base = (base or settings.osv_bulk_url).rstrip("/")
        self.client = httpx.AsyncClient(timeout=600, follow_redirects=True, verify=settings.http_proxy_ca or True)

    async def close(self):
        await self.client.aclose()

    async def ensure(self, eco: str, force: bool = False) -> int:
        name = eco.split(":")[0]
        async with _zip_lock(name):
            meta = db.q1("SELECT * FROM osv_bulk_meta WHERE ecosystem=?", (eco,))
            if meta and not force:
                age = datetime.now(timezone.utc) - datetime.fromisoformat(meta["fetched_at"])
                if age < timedelta(hours=settings.osv_bulk_hours):
                    return meta["count"]
            zpath, tag, whole = await self._download(name, eco, force)
            if meta and tag and meta["etag"] == tag and not force:
                db.x("UPDATE osv_bulk_meta SET fetched_at=? WHERE ecosystem=?", (db.now(), eco))
                return meta["count"]
            loaded = await asyncio.to_thread(self._load_zip, _same_zip_ecosystems(eco) if whole else [eco], zpath, force)
            for e, (n, newest) in loaded.items():
                self._loaded(e, tag, n, newest)
            return loaded[eco][0]

    def _loaded(self, eco: str, tag: str, n: int, newest: str):
        db.x("""INSERT INTO osv_bulk_meta VALUES (?,?,?,?) ON CONFLICT(ecosystem) DO UPDATE SET
                fetched_at=excluded.fetched_at, etag=excluded.etag, count=excluded.count""", (eco, db.now(), tag, n))
        db.event("feed", f"OSV bulk {eco}: {n} package advisories loaded, newest change {newest[:10] or 'unknown'}")
        if newest and datetime.now(timezone.utc) - _parse_ts(newest) > timedelta(days=STALE_DAYS):
            msg = (f"OSV bulk {eco}: the newest advisory change is from {newest[:10]}, so this data is out of date "
                   f"and new CVEs are missed. Check osv_bulk_url ({self.base}) or use osv_mode: api.")
            log.warning(msg)
            db.event("feed", msg)

    async def _download(self, name: str, eco: str, force: bool):
        """-> (local zip, tag, whether it holds all releases). `name` is the export to
        fetch: the whole ecosystem for distros ("Ubuntu", "Debian").

        OSV stopped updating the per-release exports ("Debian:12/all.zip", "Ubuntu:24.04:LTS/all.zip") in
        October 2024; they are still served, so a scanner using them silently missed every newer CVE. The
        ecosystem export holds all releases and is filtered by release when it is loaded. It is downloaded once
        for all releases of a distro. A file:// mirror may still hold per-release zips: those are used when the
        ecosystem one is missing."""
        from pathlib import Path
        from urllib.parse import quote
        d = Path(settings.data_dir) / "osv"
        d.mkdir(parents=True, exist_ok=True)
        zpath = d / (name.replace(":", "_").replace(" ", "_") + ".zip")
        if self.base.startswith("file://"):
            root = Path(self.base[7:])
            src = root / name / "all.zip"
            if not src.exists():
                src = root / eco / "all.zip"
            st = src.stat()
            tag = f"{src}:{st.st_size}:{int(st.st_mtime)}"
            if not (zpath.exists() and self._zip_tag(name) == tag):
                shutil.copyfile(src, zpath)
                self._set_zip_tag(name, tag)
            return zpath, tag, src.parent.name == name
        meta = db.q1("SELECT * FROM osv_bulk_meta WHERE ecosystem=?", ("zip:" + name,))
        if meta and zpath.exists() and not force:
            age = datetime.now(timezone.utc) - datetime.fromisoformat(meta["fetched_at"])
            if age < timedelta(hours=settings.osv_bulk_hours):
                return zpath, meta["etag"], True
        url = f"{self.base}/{quote(name)}/all.zip"
        headers = {"If-None-Match": meta["etag"]} if meta and meta["etag"] and zpath.exists() else {}
        async with self.client.stream("GET", url, headers=headers) as r:
            if r.status_code == 304:
                self._set_zip_tag(name, meta["etag"])
                return zpath, meta["etag"], True
            if r.status_code != 200:
                raise RuntimeError(f"OSV bulk {url}: HTTP {r.status_code}")
            tmp = zpath.with_suffix(".part")
            with open(tmp, "wb") as fh:
                async for chunk in r.aiter_bytes(1 << 20):
                    fh.write(chunk)
            tmp.replace(zpath)
            tag = r.headers.get("etag") or f"{url}:{db.now()}"
        self._set_zip_tag(name, tag)
        return zpath, tag, True

    @staticmethod
    def _zip_tag(name: str):
        row = db.q1("SELECT etag FROM osv_bulk_meta WHERE ecosystem=?", ("zip:" + name,))
        return row["etag"] if row else None

    @staticmethod
    def _set_zip_tag(name: str, tag: str):
        db.x("""INSERT INTO osv_bulk_meta VALUES (?,?,?,0) ON CONFLICT(ecosystem) DO UPDATE SET
                fetched_at=excluded.fetched_at, etag=excluded.etag""", ("zip:" + name, db.now(), tag))

    @staticmethod
    def _load_zip(ecos: list[str], zpath, force: bool = False) -> dict[str, tuple[int, str]]:
        """Bring osv_bulk up to date with the zip, for each of `ecos` (all in this zip).
        -> {ecosystem: (package advisories stored, newest `modified` of the advisories that apply to it)}.

        The zip's directory has a checksum per advisory. Advisories whose checksum was stored by an earlier load are
        not read again, so a refresh costs what changed. Written in small transactions: memory stays flat, the UI
        gets its turn at the database, every advisory is replaced as a whole, and a load that was interrupted
        continues where it stopped. A change to what _trim keeps only reaches advisories that are loaded again:
        empty osv_bulk_files in a migration then."""
        import zipfile
        known: dict[str, dict[str, int]] = {}
        for eco in ecos:
            rows = [] if force else db.q("SELECT id, crc FROM osv_bulk_files WHERE ecosystem=?", (eco,))
            known[eco] = {r["id"]: r["crc"] for r in rows}
        with zipfile.ZipFile(zpath) as zf, _BulkBatch() as batch:
            members = {i.filename[:-5]: i for i in zf.infolist() if i.filename.endswith(".json")}
            for vid, info in members.items():
                todo = [e for e in ecos if known[e].get(vid) != info.CRC]
                if not todo:
                    continue
                try:
                    v = _advisory(zf.read(info), todo)
                except Exception:
                    log.warning("OSV bulk: %s in %s can't be read", info.filename, zpath)
                    continue
                for eco in todo:
                    batch.add(eco, vid, info.CRC, v)
        out = {}
        for eco in ecos:
            stored = known.pop(eco).keys() or {r["id"] for r in db.q(  # first load by this version, or forced
                "SELECT id FROM osv_bulk_files WHERE ecosystem=? UNION SELECT id FROM osv_bulk WHERE ecosystem=?",
                (eco, eco))}
            gone = [(eco, i) for i in sorted(stored - members.keys())]
            for i in range(0, len(gone), 1000):
                with db.tx() as c:
                    c.executemany("DELETE FROM osv_bulk WHERE ecosystem=? AND id=?", gone[i:i + 1000])
                    c.executemany("DELETE FROM osv_bulk_files WHERE ecosystem=? AND id=?", gone[i:i + 1000])
            n = db.q1("SELECT COUNT(*) n FROM osv_bulk WHERE ecosystem=?", (eco,))["n"]
            newest = db.q1("SELECT MAX(modified) m FROM osv_bulk_files WHERE ecosystem=?", (eco,))["m"]
            out[eco] = (n, newest or "")
        return out

    async def query_ids(self, queries: list[dict]) -> list[list[str]]:
        for eco in {q["package"]["ecosystem"] for q in queries}:
            await self.ensure(eco)
        # A system's few thousand packages, each read from the database and matched here: minutes of CPU on a
        # large host. Off the event loop, or /healthz stops answering and the liveness probe kills the scan.
        return await asyncio.to_thread(self._match_ids, queries)

    @staticmethod
    def _match_ids(queries: list[dict]) -> list[list[str]]:
        from diysca.scanning.correlate import evaluate
        out = []
        for q in queries:
            eco, name, ver = q["package"]["ecosystem"], q["package"]["name"], q["version"]
            t = eco_pkg_type(eco)
            ids = []
            for r in db.q("SELECT id, raw FROM osv_bulk WHERE ecosystem=? AND package=?", (eco, name)):
                v = json.loads(r["raw"])
                if v.get("withdrawn"):
                    continue
                if any(evaluate(a, ver, t)[0] for a in v.get("affected") or []):
                    ids.append(r["id"])
            out.append(ids)
        return out

    async def get_vuln(self, vid: str) -> dict:
        return await asyncio.to_thread(self._vuln, vid)

    @staticmethod
    def _vuln(vid: str) -> dict:
        rows = db.q("SELECT raw FROM osv_bulk WHERE id=?", (vid,))
        if not rows:
            return {}
        v = json.loads(rows[0]["raw"])
        for r in rows[1:]:
            v["affected"] += json.loads(r["raw"])["affected"]
        return v


def make_osv_client():
    """OSV (api or bulk), plus the extra sources from config.yml / the Sources page when any are enabled."""
    from diysca.scanning.sources import MultiClient, SourcesClient
    primary = BulkOSVClient() if settings.osv_mode == "bulk" else OSVClient()
    extra = SourcesClient()
    return MultiClient(primary, extra) if extra.names else primary
