"""Scan orchestration: inventory -> hosts -> facts -> repos -> CVEs -> findings -> alerts."""
from __future__ import annotations

import asyncio
import ctypes
import logging

from diysca.core import db, events
from diysca.core.config import settings
from diysca.scanning.collectors import COLLECT_SCRIPT, HostFacts, parse_collect_output
from diysca.scanning.containers import discover_containers, sync_container_hosts
from diysca.scanning.correlate import correlate, correlate_lang
from diysca.scanning.feeds import (
    OSVClient,
    apply_enrichment,
    make_osv_client,
    nvd_enrich,
    osv_ecosystem,
    refresh_kev,
)
from diysca.scanning import hints, windows
from diysca.scanning.inventory import load_inventory
from diysca.scanning import binaries
from diysca.scanning.langpkgs import lang_script, merge_lang, parse_lang_output
from diysca.scanning.repos import collect_repo_versions
from diysca.scanning.transport import transport_for

log = logging.getLogger("diysca")
_scan_lock = asyncio.Lock()
running: set[int] = set()


# last result per inventory source: {source: {"at", "ok", "hosts", "error"}} (Settings -> Inventory)
inventory_status: dict[str, dict] = {}


def _sources(paths, with_providers):
    for path in paths or settings.inventories:
        yield path, path, lambda path=path: load_inventory(path, settings.use_ansible_inventory_cli)
    if with_providers:
        from diysca.scanning import providers
        for cfg in settings.inventory_providers or []:
            if isinstance(cfg, dict) and cfg.get("enabled", True):
                yield providers.source(cfg), providers.label(cfg), lambda cfg=cfg: providers.discover(cfg)


def import_inventories(paths: list[str] | None = None, providers: bool | None = None) -> int:
    """Ansible inventories and inventory providers -> hosts. paths given: only those (no providers)."""
    n = 0
    for src, label, load in _sources(paths, paths is None if providers is None else providers):
        try:
            hosts = load()
        except Exception as e:
            db.event("inventory", f"{label}: {e}")
            inventory_status[src] = {"at": db.now(), "ok": False, "hosts": 0, "error": str(e)[:500]}
            continue
        inventory_status[src] = {"at": db.now(), "ok": True, "hosts": len(hosts), "error": ""}
        path = src
        taken = []
        if src.startswith("provider:"):
            # Names from a provider are cloud or hypervisor metadata (a VM's Name tag): whoever may tag a VM must not
            # be able to take over the address, user and key of a system that came from somewhere else.
            other = {r["name"] for r in db.q("SELECT name FROM hosts WHERE COALESCE(source, '') != ?", (src,))}
            taken = sorted(h.name for h in hosts if h.name in other)
            hosts = [h for h in hosts if h.name not in other]
            if taken:
                msg = (f"{len(taken)} system(s) skipped because another source already has a system of that name: "
                       + ", ".join(taken[:10]) + (" ..." if len(taken) > 10 else ""))
                inventory_status[src].update(hosts=len(hosts), error=msg)
                db.event("inventory", f"{label}: {msg}")
        for h in hosts:
            db.x("""INSERT INTO hosts(name, address, port, ssh_user, key_file, connection, groups, source)
                    VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT(name) DO UPDATE SET address=excluded.address, port=excluded.port,
                      ssh_user=excluded.ssh_user, key_file=excluded.key_file, connection=excluded.connection,
                      groups=excluded.groups, source=excluded.source""",
                 (h.name, h.address, h.port, h.user, h.key_file, h.connection, ",".join(sorted(h.groups)), path))
            n += 1
        db.event("inventory", f"imported {len(hosts)} hosts from {label}")
    return n


def store_results(host_id: int, facts: HostFacts, ecosystem: str | None, repo_versions, repo_status,
                  candidates, lang_pkgs=None, lang_candidates=None):
    """candidates / lang_candidates = None means "that feed failed": keep those findings as they are."""
    now = db.now()
    lang_pkgs = lang_pkgs or []
    with db.tx() as c:
        c.execute("""UPDATE hosts SET os_id=?, os_version=?, os_pretty=?, os_codename=?, arch=?, kernel=?,
                     ecosystem=?, pkg_type=?, last_scan=?, last_status='ok', last_error=NULL WHERE id=?""",
                  (facts.os_id, facts.os_version, facts.os_pretty, facts.os_codename, facts.arch, facts.kernel,
                   ecosystem, facts.pkg_type, now, host_id))
        c.execute("DELETE FROM packages WHERE host_id=?", (host_id,))
        repos_ok = hints.repos_complete(repo_status)
        mapped = {str(e.get("package")) for e in settings.local_packages if isinstance(e, dict)}
        origins = {p.name: hints.origin(p.name, p.version, p.maintainer, facts.os_version, p.name in repo_versions,
                                        repos_ok, mapped, settings.distro_maintainers) for p in facts.packages}
        rows = [(host_id, p.name, p.version, p.arch, p.source_name, p.source_version, p.type,
                 repo_versions.get(p.name), "", None, p.homepage or None, p.maintainer or None, origins[p.name])
                for p in facts.packages]
        rows += [(host_id, p.name, p.version, "", p.name, p.version, "lang", None, p.ecosystem,
                  ", ".join(p.locations[:5]), None, None, None) for p in lang_pkgs]
        rows += [(host_id, m["name"], m["version"], "", m["owner"], m["version"], "apache", None, "Apache",
                  m["path"] + (f" (package {m['owner']})" if m["owner"] else " (not from a package)"), None, None, None)
                 for m in getattr(facts, "apache", [])]
        c.executemany("""INSERT INTO packages(host_id,name,version,arch,source_name,source_version,type,repo_version,
                           ecosystem,location,homepage,maintainer,origin) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
        c.execute("DELETE FROM repos WHERE host_id=?", (host_id,))
        c.executemany("""INSERT INTO repos(host_id,kind,url,suite,components,name,file,enabled,status,error,pkg_count,fetched_at)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                      [(host_id, r.kind, r.url, r.suite, " ".join(r.components), r.name, r.file, int(r.enabled),
                        st, err, cnt, now) for r, st, err, cnt in repo_status])
        evaluated, all_cands = set(), []
        if candidates is not None:
            evaluated.add("os")
            all_cands += candidates
        if lang_candidates is not None:
            evaluated.add("lang")
            all_cands += lang_candidates
        seen = set()
        for cd in all_cands:
            seen.add((cd.ecosystem, cd.package, cd.vuln_id))
            os_pkg = not cd.ecosystem
            status = "inactive" if os_pkg and hints.kernel_not_running(cd.binaries, facts.kernel) else "open"
            hint = "obsolete" if os_pkg and hints.obsolete(cd.binaries, repo_versions, repo_status) else None
            if hint and any(origins.get(b) == "local" for b in cd.binaries):
                hint = "local"  # installed by hand: its upstream fixes it, removing it is wrong
            c.execute("""INSERT INTO findings(host_id,package,version,source_name,ecosystem,location,binaries,osv_ids,summary,
                           vuln_id,cve,fixed_version,repo_version,fix_in_repo,severity,cvss_score,status,hint,first_seen,last_seen)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(host_id,ecosystem,package,vuln_id) DO UPDATE SET
                           version=excluded.version, location=excluded.location, binaries=excluded.binaries,
                           osv_ids=excluded.osv_ids, summary=excluded.summary, fixed_version=excluded.fixed_version,
                           repo_version=excluded.repo_version, fix_in_repo=excluded.fix_in_repo,
                           severity=CASE WHEN excluded.severity='UNKNOWN' THEN findings.severity ELSE excluded.severity END,
                           cvss_score=COALESCE(excluded.cvss_score, findings.cvss_score),
                           status=CASE WHEN findings.status='ignored' THEN 'ignored' ELSE excluded.status END,
                           hint=excluded.hint,
                           resolved_at=NULL, resolved_version=NULL, resolution=NULL,
                           last_seen=excluded.last_seen""",
                      (host_id, cd.package, cd.version, cd.package, cd.ecosystem, cd.location or None,
                       ",".join(cd.binaries), ",".join(cd.osv_ids), cd.summary[:500], cd.vuln_id,
                       cd.vuln_id if cd.vuln_id.startswith("CVE-") else None, cd.fixed_version, cd.repo_version,
                       int(cd.fix_in_repo), cd.severity, cd.cvss_score, status, hint, now, now))
        # what is installed now, to tell "upgraded" from "removed"
        installed: dict[tuple[str, str], str] = {}
        for p in facts.packages:
            installed.setdefault(("", p.source_name or p.name), p.source_version or p.version)
            installed.setdefault(("", p.name), p.version)
        for p in lang_pkgs:
            installed[(p.ecosystem, p.name)] = p.version
        for row in c.execute("""SELECT id, ecosystem, package, version, vuln_id FROM findings
                                WHERE host_id=? AND status IN ('open','inactive')""",
                             (host_id,)).fetchall():
            kind = "lang" if row["ecosystem"] else "os"
            if kind in evaluated and (row["ecosystem"], row["package"], row["vuln_id"]) not in seen:
                cur = installed.get((row["ecosystem"], row["package"]))
                how = "removed" if cur is None else ("not-affected" if cur == row["version"] else "upgraded")
                c.execute("UPDATE findings SET status='resolved', resolved_at=?, resolved_version=?, resolution=? WHERE id=?",
                          (now, cur, how, row["id"]))


_host_locks: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Lock]] = {}


def _host_lock(host_id: int) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    have = _host_locks.get(host_id)
    if have is None or have[0] is not loop:  # the CLI runs several event loops one after the other
        have = _host_locks[host_id] = (loop, asyncio.Lock())
    return have[1]


def _release_memory():
    """Give the memory a scan needed back to the system. glibc otherwise keeps it for the life of the server."""
    try:
        ctypes.CDLL(None).malloc_trim(0)
    except (AttributeError, OSError):  # musl, macOS
        pass


async def scan_host(host_id: int, client: OSVClient | None = None, send_alerts: bool = True,
                    with_containers: bool = True) -> dict:
    """Scan one system. Two scans of the same system never overlap: the second waits for the first (the scheduler
    and a click on Scan, or the rescan after a mitigation), so it always sees the state after it was asked."""
    async with _host_lock(host_id):
        try:
            return await _scan_host(host_id, client, send_alerts, with_containers)
        finally:
            await asyncio.to_thread(_release_memory)


async def _scan_host(host_id: int, client: OSVClient | None, send_alerts: bool, with_containers: bool) -> dict:
    h = db.q1("SELECT * FROM hosts WHERE id=?", (host_id,))
    if h is None:
        raise KeyError(host_id)
    running.add(host_id)
    own_client = client is None
    client = client or make_osv_client()
    problems: list[str] = []
    containers: list = []
    try:
        lang_pkgs = []
        if windows.is_windows(h):
            async with transport_for(h) as t:
                facts = windows.parse(await t.run(windows.script()))
            store_results(host_id, facts, None, {}, {}, None, [], None)
            db.x("UPDATE hosts SET last_status='partial', last_error=? WHERE id=?", (windows.NOTE, host_id))
            db.event("scan", f"{h['name']}: Windows inventory, {len(facts.packages)} updates and programs")
            return {"host": h["name"], "packages": len(facts.packages), "language_packages": 0, "open_findings": 0,
                    "alerts_sent": 0, "error": windows.NOTE}
        async with transport_for(h) as t:
            facts = parse_collect_output(await t.run(COLLECT_SCRIPT))
            if not facts.packages:
                raise RuntimeError("no package manager database found (dpkg/rpm/apk)")
            # The repo indexes and the two file searches don't need each other: run them side by side.
            is_container = h["kind"] == "container"
            paths = settings.container_lang_scan_paths if is_container else settings.lang_scan_paths
            wait_for = [collect_repo_versions(facts, t)]
            if settings.scan_languages:
                wait_for.append(t.run(lang_script(paths), timeout=settings.lang_scan_timeout))
                if settings.scan_binaries:
                    wait_for.append(binaries.scan(t, settings.binary_scan_paths or paths, settings.lang_scan_timeout))
            repos, lang_out, programs = [*await asyncio.gather(*wait_for, return_exceptions=True), None, None][:3]
            if isinstance(repos, BaseException):
                raise repos
            repo_versions, repo_status = repos
            failed = [(r, err) for r, st, err, _n in repo_status if st == "error"]
            if failed:  # without its repos a system looks as if it had nothing to patch: say so
                r, err = failed[0]
                problems.append(f"{len(failed)} of {len(repo_status)} package repos could not be read, so fixes in "
                                f"them are not seen (first: {r.url[:80]}: {err[:160]})")
            if settings.scan_languages:
                try:
                    if isinstance(lang_out, BaseException):
                        raise lang_out
                    lang_pkgs = parse_lang_output(lang_out)
                except Exception as e:
                    problems.append(f"language package scan failed: {e}")
                if isinstance(programs, Exception):
                    problems.append(f"Go / Rust program scan failed: {programs}")
                elif programs:
                    lang_pkgs = merge_lang(lang_pkgs, programs)
            if with_containers and settings.scan_containers and h["kind"] != "container":
                try:
                    containers = await discover_containers(t)
                except Exception as e:
                    problems.append(f"container discovery failed: {e}")
        unmanaged = [m["name"] for m in facts.apache if not m["managed"]]
        if unmanaged:
            problems.append(f"Apache: {', '.join(unmanaged[:10])} not from an OS package, so diysca can't check "
                            "them for CVEs (modules from packages are checked through their package)")
        eco = osv_ecosystem(facts.os_id, facts.os_version, facts.os_pretty)
        candidates = lang_candidates = None
        if eco is None:
            problems.append(f"OS '{facts.os_pretty or facts.os_id}' has no OSV ecosystem mapping yet")
        else:
            try:
                candidates = await correlate(facts, eco, client, repo_versions)
            except Exception as e:
                problems.append(f"vulnerability feed error: {e}")
        try:
            lang_candidates = await correlate_lang(lang_pkgs, client)
        except Exception as e:
            problems.append(f"vulnerability feed error (language packages): {e}")
        # database work for a few hundred packages: off the event loop, so the UI keeps answering during scans
        await asyncio.to_thread(store_results, host_id, facts, eco, repo_versions, repo_status, candidates, lang_pkgs,
                                lang_candidates)
        await asyncio.to_thread(apply_enrichment)
        feed_err = "; ".join(problems) or None
        if feed_err:
            db.x("UPDATE hosts SET last_status='partial', last_error=? WHERE id=?", (feed_err[:1000], host_id))
        n_open = db.q1("SELECT COUNT(*) n FROM findings WHERE host_id=? AND status='open'", (host_id,))["n"]
        db.event("scan", f"{h['name']}: {len(facts.packages)} OS + {len(lang_pkgs)} language packages, "
                         f"{n_open} open findings" + (f" ({feed_err})" if feed_err else ""))
        sent = sum(r for r in await events.emit_async("scan.finished", host_id=host_id, send_alerts=send_alerts,
                                                      open_findings=n_open) if isinstance(r, int))
        result = {"host": h["name"], "packages": len(facts.packages), "language_packages": len(lang_pkgs),
                  "open_findings": n_open, "alerts_sent": sent, "error": feed_err}
    except Exception as e:
        db.x("UPDATE hosts SET last_scan=?, last_status='error', last_error=? WHERE id=?",
             (db.now(), str(e)[:500], host_id))
        db.event("scan", f"{h['name']}: FAILED {e}")
        return {"host": h["name"], "error": str(e)}
    finally:
        running.discard(host_id)
        if own_client and not containers:
            await client.close()
    try:
        if with_containers and settings.scan_containers and h["kind"] != "container":
            child_ids = sync_container_hosts(h, containers)
            result["containers"] = [await scan_host(cid, client, send_alerts, with_containers=False)
                                    for cid in child_ids]
    finally:
        if own_client and containers:
            await client.close()
    return result


def select_hosts(hosts: str | list[str] | None = None, ids: list[int] | None = None,
                 include_disabled: bool = False) -> list[int]:
    """Systems to scan: host patterns ("web*,db1", "group:prod", "!test-*", like alert subscriptions) and / or
    ids, limited to the caller's scope. Nothing given: every enabled system. Disabled systems only by
    explicit id or exact name (or include_disabled)."""
    from diysca.core import scope
    from diysca.core.patterns import host_matches
    pats = ",".join(hosts) if isinstance(hosts, (list, tuple)) else (hosts or "")
    parts = [p.strip() for p in pats.split(",") if p.strip()]
    if parts and all(p.startswith("!") for p in parts):
        pats = ",".join(["*", *parts])  # "!test-*" alone = everything except test-*
    want_ids = {int(i) for i in ids or []}
    names = {p.strip() for p in pats.split(",") if p.strip() and not any(c in p for c in "*?[!:")}
    out = []
    for h in db.q(f"SELECT id, name, address, groups, enabled FROM hosts WHERE 1=1{scope.clause('id')} ORDER BY name"):
        if not pats.strip() and not want_ids:
            hit = bool(h["enabled"])
        else:
            explicit = h["id"] in want_ids or h["name"] in names
            hit = explicit or (bool(pats.strip()) and host_matches(pats, h) and (h["enabled"] or include_disabled))
        if hit:
            out.append(h["id"])
    return out


_nvd_task: asyncio.Task | None = None


async def enrich_nvd(host_ids: list[int] | None = None) -> int:
    """NVD scores and descriptions for the scanned systems' CVEs (time-boxed), then alerts again, since
    severities may have changed. Errors are logged, never raised."""
    try:
        n = await nvd_enrich(host_ids=host_ids)
        if n:
            await events.emit_async("scans.finished", host_ids=host_ids or [])
        return n
    except Exception as e:
        db.event("feed", f"NVD enrichment failed: {e}")
        return 0


def start_nvd_enrichment(host_ids: list[int] | None = None):
    """Run enrich_nvd in the background, one run at a time, so scans never wait for NVD's rate limits."""
    global _nvd_task
    if _nvd_task is not None and not _nvd_task.done():
        return
    _nvd_task = asyncio.get_running_loop().create_task(enrich_nvd(host_ids))


async def scan_all(client: OSVClient | None = None, host_ids: list[int] | None = None,
                   enrich: str = "background") -> list[dict]:
    """enrich: "background" (server: NVD runs after the scan without blocking it), "inline" (CLI: time-boxed,
    before returning) or "off"."""
    async with _scan_lock:
        if settings.inventories or settings.inventory_providers:
            await asyncio.to_thread(import_inventories)
        await refresh_kev()
        from diysca.scanning import sources
        await sources.refresh_all()
        ids = host_ids if host_ids is not None else [r["id"] for r in db.q("SELECT id FROM hosts WHERE enabled=1")]
        sem = asyncio.Semaphore(settings.scan_concurrency)
        own = client is None
        client = client or make_osv_client()

        async def one(i):
            async with sem:
                try:
                    return await scan_host(i, client)
                except Exception as e:  # one system must never take the others (and the shared feed client) down
                    log.exception("scan of system %s failed", i)
                    h = db.q1("SELECT name FROM hosts WHERE id=?", (i,))
                    db.event("scan", f"{h['name'] if h else i}: FAILED {e}")
                    return {"host": h["name"] if h else str(i), "error": str(e)}

        try:
            results = await asyncio.gather(*(one(i) for i in ids))
        finally:
            if own:
                await client.close()
        try:
            await events.emit_async("scans.finished", host_ids=ids)
        except Exception as e:
            db.event("alert", f"after-scan alerts failed: {e}")
        if settings.upstream_check:
            from diysca.scanning import upstream
            try:
                await upstream.check_all()
            except Exception as e:  # a lookup must never fail the scan
                log.exception("upstream version check failed")
                db.event("scan", f"upstream version check failed: {e}")
        if enrich == "inline":
            await enrich_nvd(ids)
        elif enrich == "background":
            start_nvd_enrichment(ids)
        return list(results)


def _first_scan_delay() -> float:
    """Seconds until the first scheduled scan: a restart doesn't rescan everything if the last scan is recent."""
    from datetime import datetime, timezone
    interval = settings.scan_interval_hours * 3600
    r = db.q1("SELECT MAX(last_scan) last FROM hosts")
    try:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(r["last"])).total_seconds()
    except (TypeError, ValueError):
        return 10
    return max(10.0, interval - age)


async def scheduler():
    if settings.scan_interval_hours <= 0:
        return
    await asyncio.sleep(_first_scan_delay())
    while True:
        try:
            await scan_all()
        except Exception as e:  # never let the loop die
            log.exception("scheduled scan failed")
            db.event("scan", f"scheduled scan failed: {e}")
        await asyncio.sleep(settings.scan_interval_hours * 3600)
