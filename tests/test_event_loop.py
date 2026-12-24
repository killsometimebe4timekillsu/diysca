"""A scan must never block the event loop: /healthz (the liveness probe) has to answer while a large system is
matched against the advisories. On 2026-12-24 the bulk match ran on the loop for over 3 minutes, and the probe
killed every scheduled scan."""
import asyncio
import json
import time

from diysca.core import db
from diysca.scanning import correlate, feeds


def _ticks_while(coro_factory, slow):
    """Run the coroutine and count how often a 10 ms ticker got a turn meanwhile."""
    async def go():
        ticks = 0
        done = asyncio.Event()

        async def ticker():
            nonlocal ticks
            while not done.is_set():
                ticks += 1
                await asyncio.sleep(0.01)
        t = asyncio.create_task(ticker())
        try:
            result = await coro_factory()
        finally:
            done.set()
            await t
        return result, ticks
    return asyncio.run(go())


def _advisory(vid, pkg):
    return {"id": vid, "affected": [{"package": {"ecosystem": "Debian:13", "name": pkg},
                                     "ranges": [{"type": "ECOSYSTEM",
                                                 "events": [{"introduced": "0"}, {"fixed": "2.0-1"}]}]}]}


def test_bulk_match_leaves_the_event_loop_free(monkeypatch):
    pkgs = [f"p{i}" for i in range(20)]
    for i, p in enumerate(pkgs):
        db.x("INSERT INTO osv_bulk (ecosystem, package, id, raw) VALUES (?,?,?,?)",
             ("Debian:13", p, f"DSA-{i}", json.dumps(_advisory(f"DSA-{i}", p))))
    real = correlate.evaluate

    def slow_evaluate(*a, **kw):  # stands in for minutes of matching on a big host
        time.sleep(0.02)
        return real(*a, **kw)
    monkeypatch.setattr(correlate, "evaluate", slow_evaluate)
    c = feeds.BulkOSVClient("https://osv.example")

    async def no_download(eco, force=False):
        return 0
    monkeypatch.setattr(c, "ensure", no_download)
    queries = [{"package": {"name": p, "ecosystem": "Debian:13"}, "version": "1.0-1"} for p in pkgs]

    ids, ticks = _ticks_while(lambda: c.query_ids(queries), slow_evaluate)
    assert ids == [[f"DSA-{i}"] for i in range(20)]
    assert ticks >= 10  # ~0.4 s of matching: the loop kept running (on the loop it would be 1)

    v, _ = _ticks_while(lambda: c.get_vuln("DSA-3"), slow_evaluate)
    assert v["id"] == "DSA-3"
