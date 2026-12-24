"""Updates for packages installed by hand (packages.origin = 'local').

No repo of the host offers them, so apt/dnf never shows an update. Their source is looked up instead:

* an entry in ``local_packages`` (config.yml)::

      local_packages:
        - package: rockpi-sata
          github: akgnah/rockpi-sata            # releases, else tags
        - package: myagent
          forgejo: https://git.example.com/ops/myagent
        - package: vendor-tool
          url: https://vendor.example.com/downloads/
          regex: 'vendor-tool_([0-9.]+)_amd64\\.deb'
        - package: cuda-keyring
          ignore: true                      # known, no upstream to check

* else the package's own Homepage (dpkg) / URL (rpm) when it is a github.com/<owner>/<repo> address.

Only version information is read (one GET per package and day); nothing is downloaded or installed from there.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone

import httpx

from diysca.core import db
from diysca.core.config import settings
from diysca.core.versions import dpkg_compare, rpm_compare

log = logging.getLogger(__name__)

_GITHUB = re.compile(r"^https?://(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?(?:[#?].*)?$")
_TAG_VERSION = re.compile(r"(\d+(?:[._]\d+)*(?:[-.]?(?:rc|beta|alpha)\.?\d*)?)")


def _mapping() -> dict[str, dict]:
    return {str(e["package"]): e for e in settings.local_packages if isinstance(e, dict) and e.get("package")}


def resolve(package: str, homepage: str | None) -> dict | None:
    """Where to look up `package`: {"kind", "ref", "url", "regex"?}; None = nothing to check."""
    e = _mapping().get(package)
    if e:
        if e.get("ignore"):
            return None
        if e.get("github"):
            ref = str(e["github"]).strip("/")
            return {"kind": "github", "ref": ref, "url": f"https://github.com/{ref}"}
        if e.get("forgejo"):
            ref = str(e["forgejo"]).rstrip("/")
            return {"kind": "forgejo", "ref": ref, "url": ref}
        if e.get("url"):
            return {"kind": "url", "ref": str(e["url"]), "url": str(e.get("homepage") or e["url"]),
                    "regex": str(e.get("regex") or r"(\d+(?:\.\d+)+)")}
    m = _GITHUB.match((homepage or "").strip())
    if m:
        ref = f"{m.group(1)}/{m.group(2)}"
        return {"kind": "github", "ref": ref, "url": f"https://github.com/{ref}"}
    return None


def tag_version(tag: str) -> str:
    """v1.24.0 -> 1.24.0, rockpi-sata-0.16 -> 0.16, release_2_3 -> 2.3"""
    m = _TAG_VERSION.search(tag or "")
    return m.group(1).replace("_", ".") if m else ""


def upstream_part(installed: str) -> str:
    """The upstream version inside a package version: 1:1.23.0-1+rpt1 -> 1.23.0, 2.1-3.el9 -> 2.1."""
    v = re.sub(r"^\d+:", "", installed or "")
    v = v.rsplit("-", 1)[0] if "-" in v else v
    return re.split(r"[+~]", v)[0]


def newer(latest: str | None, installed: str, pkg_type: str = "deb") -> bool:
    if not latest or not installed:
        return False
    cmp = rpm_compare if pkg_type == "rpm" else dpkg_compare
    try:
        return cmp(latest, upstream_part(installed)) > 0
    except Exception:
        return False


async def _latest(c: httpx.AsyncClient, spec: dict) -> str:
    kind, ref = spec["kind"], spec["ref"]
    if kind in ("github", "forgejo"):
        if kind == "github":
            api, headers = f"https://api.github.com/repos/{ref}", {"Accept": "application/vnd.github+json"}
            if settings.github_token:
                headers["Authorization"] = f"Bearer {settings.github_token}"
        else:
            m = re.match(r"^(https?://[^/]+)/(.+)$", ref)
            if not m:
                raise ValueError(f"not a repository URL: {ref}")
            api, headers = f"{m.group(1)}/api/v1/repos/{m.group(2)}", {}
        r = await c.get(f"{api}/releases/latest", headers=headers)
        if r.status_code == 200 and (v := tag_version(r.json().get("tag_name", ""))):
            return v
        if r.status_code not in (200, 404):
            r.raise_for_status()
        r = await c.get(f"{api}/tags", params={"per_page": 30, "limit": 30}, headers=headers)
        r.raise_for_status()
        found = [tag_version(t.get("name", "")) for t in r.json()]
        found = [v for v in found if v]
        if not found:
            raise ValueError("no releases or version tags")
        best = found[0]
        for v in found[1:]:
            if dpkg_compare(v, best) > 0:
                best = v
        return best
    r = await c.get(ref)
    r.raise_for_status()
    found = re.findall(spec["regex"], r.text)
    found = [f if isinstance(f, str) else f[0] for f in found]
    if not found:
        raise ValueError("version pattern not found on the page")
    best = found[0]
    for v in found[1:]:
        if dpkg_compare(v, best) > 0:
            best = v
    return best


async def check_all(transport: httpx.AsyncBaseTransport | None = None, force: bool = False) -> int:
    """Look up the newest upstream version of every package installed by hand. Returns the number looked up."""
    pkgs = db.q("""SELECT name, MAX(homepage) AS homepage FROM packages
                   WHERE origin='local' AND ecosystem='' GROUP BY name""")
    fresh_after = datetime.now(timezone.utc) - timedelta(hours=settings.upstream_check_hours)
    done = {r["package"]: r for r in db.q("SELECT * FROM upstream_versions")}
    todo = []
    for p in pkgs:
        spec = resolve(p["name"], p["homepage"])
        if not spec:
            continue
        old = done.get(p["name"])
        if (not force and old and old["ref"] == spec["ref"] and old["checked_at"]
                and datetime.fromisoformat(old["checked_at"]) > fresh_after):
            continue
        todo.append((p["name"], spec))
    if not todo:
        return 0
    async with httpx.AsyncClient(timeout=settings.http_timeout, verify=settings.http_proxy_ca or True,
                                 transport=transport, follow_redirects=True,
                                 headers={"User-Agent": "diysca"}) as c:
        for name, spec in todo:
            latest, err = None, None
            try:
                latest = await _latest(c, spec)
            except Exception as e:
                err = str(e)[:300]
                log.info("upstream lookup of %s (%s) failed: %s", name, spec["ref"], err)
            db.x("""INSERT INTO upstream_versions(package, kind, ref, url, latest, checked_at, error)
                    VALUES (?,?,?,?,?,?,?)
                    ON CONFLICT(package) DO UPDATE SET kind=excluded.kind, ref=excluded.ref, url=excluded.url,
                      latest=COALESCE(excluded.latest, upstream_versions.latest), checked_at=excluded.checked_at,
                      error=excluded.error""",
                 (name, spec["kind"], spec["ref"], spec["url"], latest, db.now(), err))
    db.event("scan", f"upstream versions of {len(todo)} package(s) installed by hand looked up")
    return len(todo)


def annotate(rows: list[dict]) -> list[dict]:
    """Adds source_url (where to look it up) and update_available to package rows from package_query."""
    for r in rows:
        if r.get("origin") == "local":
            spec = resolve(r["name"], r.get("homepage"))
            r["source_url"] = r.get("upstream_url") or (spec or {}).get("url") or r.get("homepage")
            r["update_available"] = newer(r.get("upstream_latest"), r["version"], r.get("type") or "deb")
        else:
            r["source_url"], r["update_available"] = None, False
    return rows
