"""
worker.py - Distributed Cloud Worker for vless2socks (Railway / Docker / VPS).
Scrapes public subscriptions, dynamically synchronizes remote sources from GitHub/Gist,
deterministically shards testing across multiple workers (anti-duplication guarantee),
and serves a verified proxy pool via REST API for client laptops (Aegis Browser).
"""
import gc
import os
import sys
import json
import time
import random
import asyncio
import hashlib
from typing import List, Dict, Any, Optional
from aiohttp import web, ClientSession, ClientTimeout, TCPConnector

# Core modules
from scraper import get_all_sources, fetch_source, fetch_remote_sources_list, HEADERS, SOURCES_FILE
from parser import parse_subscription
from singbox import build_outbound, find_singbox
from tester import test_batch, probe_liveness_batch, _proxy_key, proxy_priority

# ── Environment & Config ─────────────────────────────────────────────────────
WORKER_ID = int(os.environ.get("WORKER_ID", "0"))
TOTAL_WORKERS = int(os.environ.get("TOTAL_WORKERS", "1"))
SOURCE_URL = os.environ.get("SOURCE_URL", "").strip()
TARGET_REGIONS_RAW = os.environ.get("TARGET_REGIONS", "HK,SG,JP,ID").strip().upper()
TARGET_REGIONS = None if TARGET_REGIONS_RAW in ("ALL", "*", "") else [r.strip() for r in TARGET_REGIONS_RAW.split(",") if r.strip()]
MIN_SCORE = int(os.environ.get("MIN_SCORE", "50"))
PORT = int(os.environ.get("PORT", "8080"))
CONCURRENCY = max(1, min(int(os.environ.get("CONCURRENCY", "8")), 15))
TCP_CONCURRENCY = max(1, min(int(os.environ.get("TCP_CONCURRENCY", "40")), 120))
VERIFY_CONCURRENCY = max(1, min(int(os.environ.get("VERIFY_CONCURRENCY", "8")), 15))
SB_WORKERS = max(1, min(int(os.environ.get("SB_WORKERS", "1")), 2))
SCAN_INTERVAL = int(os.environ.get("SCAN_INTERVAL", "300"))      # 5 minutes
VERIFY_INTERVAL = int(os.environ.get("VERIFY_INTERVAL", "60"))   # 1 minute
MAX_POOL_SIZE = int(os.environ.get("MAX_POOL_SIZE", "120"))
MAX_CANDIDATES_PER_CYCLE = int(os.environ.get("MAX_CANDIDATES_PER_CYCLE", "6000"))
MAX_LATENCY_MS = int(os.environ.get("MAX_LATENCY_MS", "2500"))
CLEAN_CHECK = os.environ.get("CLEAN_CHECK", "true").lower() in ("true", "1", "yes")
RESI_ONLY = os.environ.get("RESI_ONLY", "false").lower() in ("true", "1", "yes")
GT_LOGIN_CHECK = os.environ.get("GT_LOGIN_CHECK", "false").lower() in ("true", "1", "yes")
SKIP_IP_API = os.environ.get("SKIP_IP_API", "false").lower() in ("true", "1", "yes")
KEEP_RAW_URI = os.environ.get("KEEP_RAW_URI", "false").lower() in ("true", "1", "yes")
ON_DEMAND = os.environ.get("ON_DEMAND", "true").lower() in ("true", "1", "yes")
ACTIVE_CLIENT_TTL = int(os.environ.get("ACTIVE_CLIENT_TTL", "900"))  # 15 min idle -> pause scans
RUN_SHUFFLE_SEED = random.randint(1, 2_000_000_000)  # Fresh random order on every worker boot

# ── Global State ─────────────────────────────────────────────────────────────
WORKING_POOL: List[Dict[str, Any]] = []
POOL_LOCK = asyncio.Lock()
SCAN_LOCK = asyncio.Lock()
VERIFY_LOCK = asyncio.Lock()

STATE = {
    "worker_id": WORKER_ID,
    "total_workers": TOTAL_WORKERS,
    "status": "starting",
    "on_demand": ON_DEMAND,
    "uptime_start": time.time(),
    "last_client_seen": time.time(),
    "last_scan_time": 0,
    "last_scan_duration": 0,
    "last_verify_time": 0,
    "remote_sources_count": 0,
    "assigned_sources_count": 0,
    "total_scraped": 0,
    "total_sharded": 0,
    "total_tested": 0,
    "scan_offset": 0,
    "active_pool_count": 0,
    "country_counts": {},
    "grade_counts": {},
    "last_log": "Worker starting (low-RAM on-demand mode)...",
}


def _mark_client_active(reason: str = ""):
    STATE["last_client_seen"] = time.time()
    if ON_DEMAND and not SCAN_LOCK.locked():
        if len(WORKING_POOL) < 8 or STATE.get("status") == "sleeping_idle":
            if reason:
                _log(f"Client activity ({reason}) detected with low/idle pool; triggering scan...")
            asyncio.create_task(run_scan_cycle())


def _is_on_demand_active() -> bool:
    if not ON_DEMAND:
        return True
    return (time.time() - float(STATE.get("last_client_seen", 0))) <= ACTIVE_CLIENT_TTL


def _recompute_pool_stats():
    """Keeps STATE pool counters synchronized with WORKING_POOL."""
    cc_map: Dict[str, int] = {}
    grade_map: Dict[str, int] = {}
    for p in WORKING_POOL:
        c = p.get("country", "??")
        g = p.get("clean_grade", "C")
        cc_map[c] = cc_map.get(c, 0) + 1
        grade_map[g] = grade_map.get(g, 0) + 1
    STATE["active_pool_count"] = len(WORKING_POOL)
    STATE["country_counts"] = cc_map
    STATE["grade_counts"] = grade_map


def _log(msg: str):
    timestamp = time.strftime("[%Y-%m-%d %H:%M:%S]")
    line = f"{timestamp} [Worker #{WORKER_ID}/{TOTAL_WORKERS}] {msg}"
    print(line, flush=True)
    STATE["last_log"] = msg


def _proxy_sharding_key(p: Dict[str, Any]) -> str:
    return f"{p.get('server','')}:{p.get('server_port',0)}:{p.get('uuid', p.get('password',''))}"


def _dedupe_pool_by_ip(items: List[Dict[str, Any]], max_size: int) -> List[Dict[str, Any]]:
    """Keep at most 1 proxy per exit_ip (highest clean_score, lowest latency)."""
    sorted_items = sorted(items, key=lambda x: (-x.get("clean_score", 0), x.get("latency", 9999)))
    out: List[Dict[str, Any]] = []
    seen_keys = set()
    seen_ips = set()
    for p in sorted_items:
        k = _proxy_sharding_key(p)
        ip = str(p.get("exit_ip", "") or "").strip()
        if k in seen_keys or (ip and ip in seen_ips):
            continue
        seen_keys.add(k)
        if ip:
            seen_ips.add(ip)
        out.append(p)
        if len(out) >= max_size:
            break
    return out


def _belongs_to_worker(p: Dict[str, Any], worker_id: int, total_workers: int) -> bool:
    """Deterministic hash modulo sharding: strictly prevents duplicate testing."""
    if total_workers <= 1:
        return True
    key = _proxy_sharding_key(p)
    h = int(hashlib.md5(key.encode("utf-8")).hexdigest(), 16)
    return (h % total_workers) == worker_id


# ── Background Scan Loop ─────────────────────────────────────────────────────
async def run_scan_cycle():
    """Executes one full scrape-shard-test cycle."""
    if SCAN_LOCK.locked():
        _log("Scan cycle already in progress, skipping duplicate trigger.")
        return

    async with SCAN_LOCK:
        STATE["status"] = "scanning"
        t0 = time.time()
        _log("Starting scan cycle...")

        # 1. Fetch live remote sources from GitHub/Gist if SOURCE_URL configured
        remote_sources = []
        if SOURCE_URL:
            _log(f"Syncing live sources from remote URL: {SOURCE_URL}")
            async with ClientSession(headers=HEADERS) as session:
                remote_sources = await fetch_remote_sources_list(session, SOURCE_URL)
            STATE["remote_sources_count"] = len(remote_sources)
            _log(f"Remote sync fetched {len(remote_sources)} custom source URLs.")

        # 2. Gather all sources (built-in + local sources.txt + remote live sources)
        all_sources = get_all_sources(extra_urls=remote_sources)
        sorted_sources = sorted(list(set(all_sources)))

        # Fetch all feeds across every worker; deduplicate first, then shard once by proxy hash
        # (prevents losing ~50% of candidates when feed URLs and proxy hashes are split separately)
        my_sources = sorted_sources
        STATE["assigned_sources_count"] = len(my_sources)
        _log(f"Scraping all {len(my_sources)} subscription feeds before hash sharding...")

        # 4. Scrape feeds in small batches + strip raw_uri & shard immediately to keep RAM low
        sharded_proxies = []
        seen = set()
        total_scraped_unique = 0
        connector = TCPConnector(ssl=False, limit=25)
        async with ClientSession(headers=HEADERS, connector=connector) as session:
            for start_i in range(0, len(my_sources), 25):
                url_chunk = my_sources[start_i : start_i + 25]
                results_list = await asyncio.gather(
                    *[fetch_source(session, url) for url in url_chunk],
                    return_exceptions=True,
                )
                for res in results_list:
                    if isinstance(res, list):
                        for p in res:
                            k = _proxy_sharding_key(p)
                            if k not in seen and p.get("server"):
                                seen.add(k)
                                total_scraped_unique += 1
                                if _belongs_to_worker(p, WORKER_ID, TOTAL_WORKERS):
                                    if not KEEP_RAW_URI:
                                        p.pop("raw_uri", None)
                                    sharded_proxies.append(p)
                results_list.clear()
        seen.clear()
        gc.collect()

        STATE["total_scraped"] = total_scraped_unique
        STATE["total_sharded"] = len(sharded_proxies)
        _log(
            f"Scraped {total_scraped_unique} unique proxies; assigned {len(sharded_proxies)} "
            f"(hash % {TOTAL_WORKERS} == {WORKER_ID}, keep_raw_uri={KEEP_RAW_URI})."
        )

        if not sharded_proxies:
            _log("No proxies assigned to this worker in current cycle.")
            STATE["status"] = "idle"
            return

        # Skip nodes already alive in WORKING_POOL, shuffle cleanly per boot, and keep target priority first
        async with POOL_LOCK:
            active_keys = {_proxy_sharding_key(x) for x in WORKING_POOL}
        target_set = set(TARGET_REGIONS) if TARGET_REGIONS else None
        candidates = [p for p in sharded_proxies if _proxy_sharding_key(p) not in active_keys]
        if not candidates:
            candidates = list(sharded_proxies)
        sharded_proxies.clear()
        candidates.sort(key=_proxy_sharding_key)
        random.Random(RUN_SHUFFLE_SEED).shuffle(candidates)
        if target_set:
            candidates.sort(key=lambda p: -proxy_priority(p, target_set))

        num_candidates = len(candidates)
        offset = STATE["scan_offset"] % num_candidates
        cap = num_candidates if MAX_CANDIDATES_PER_CYCLE <= 0 else min(num_candidates, MAX_CANDIDATES_PER_CYCLE)
        ordered_candidates = [candidates[(offset + i) % num_candidates] for i in range(cap)]
        candidates.clear()
        gc.collect()

        # 6. Test Batch with 2-stage pipeline (TCP pre-check + sing-box inspection)
        STATE["status"] = "testing"
        singbox_bin = find_singbox()
        if not singbox_bin:
            _log("CRITICAL ERROR: sing-box binary not found! Testing aborted.")
            STATE["status"] = "error"
            return

        _log(
            f"Testing {len(ordered_candidates)}/{num_candidates} candidates from offset {offset} "
            f"(tcp_conc={TCP_CONCURRENCY}, sb_conc={CONCURRENCY}, sb_workers={SB_WORKERS})..."
        )

        cycle_checked = [0]

        def _progress(checked, total, res):
            cycle_checked[0] = checked
            STATE["total_tested"] = checked
            if res:
                if not KEEP_RAW_URI:
                    res.pop("raw_uri", None)
                res["outbound"] = build_outbound(res)
                merged_live = _dedupe_pool_by_ip(WORKING_POOL + [res], MAX_POOL_SIZE)
                WORKING_POOL.clear()
                WORKING_POOL.extend(merged_live)
                _recompute_pool_stats()

            if checked % 500 == 0 or checked == total:
                _log(f"Testing progress: {checked}/{total} checked. (Pool: {len(WORKING_POOL)} unique clean IPs)")

        try:
            tested_results = await asyncio.wait_for(
                test_batch(
                    ordered_candidates,
                    target_regions=TARGET_REGIONS,
                    concurrency=CONCURRENCY,
                    timeout=4.0,
                    max_latency=MAX_LATENCY_MS,
                    resi_only=RESI_ONLY,
                    clean_check=CLEAN_CHECK,
                    min_score=MIN_SCORE,
                    on_progress=_progress,
                    max_results=MAX_POOL_SIZE,
                    preserve_order=True,
                    tcp_concurrency=TCP_CONCURRENCY,
                    batch_timeout=360.0,
                    gt_login_check=GT_LOGIN_CHECK,
                    skip_ip_api=SKIP_IP_API,
                    sb_workers=SB_WORKERS,
                ),
                timeout=420.0,
            )
        except asyncio.TimeoutError:
            _log("Testing reached 420s guard limit, using proxies collected so far.")
            tested_results = list(WORKING_POOL)

        # Advance scan cursor so the next cycle inspects untouched candidates instead of repeating index 0
        if cycle_checked[0] <= 0:
            STATE["scan_offset"] = (offset + len(ordered_candidates)) % num_candidates
        else:
            STATE["scan_offset"] = (offset + cycle_checked[0]) % num_candidates

        total_ordered = len(ordered_candidates)
        ordered_candidates.clear()
        gc.collect()

        _log(
            f"Testing finished ({cycle_checked[0]}/{total_ordered} checked)! "
            f"Found {len(tested_results)} working proxies meeting CleanIP score >= {MIN_SCORE}. "
            f"Next offset: {STATE['scan_offset']}."
        )

        # 7. Attach outbound sing-box JSON blocks for instant client use
        for item in tested_results:
            item["outbound"] = build_outbound(item)

        # 8. Merge into working pool, keeping max 1 config per exit_ip (highest CleanIP score, lowest latency)
        async with POOL_LOCK:
            merged = _dedupe_pool_by_ip(WORKING_POOL + tested_results, MAX_POOL_SIZE)
            WORKING_POOL.clear()
            WORKING_POOL.extend(merged)
            _recompute_pool_stats()

            # Save snapshot to pool.json
            try:
                with open("pool.json", "w", encoding="utf-8") as f:
                    json.dump(WORKING_POOL, f, indent=2)
            except Exception:
                pass

        duration = round(time.time() - t0, 1)
        STATE["last_scan_time"] = time.time()
        STATE["last_scan_duration"] = duration
        STATE["status"] = "idle"
        _log(f"Scan cycle complete in {duration}s! Pool size: {len(WORKING_POOL)} active clean proxies.")


async def scan_worker_loop():
    """Background runner for periodic scanning (pauses when no active clients in ON_DEMAND mode)."""
    await asyncio.sleep(1)  # brief startup delay
    while True:
        try:
            if _is_on_demand_active():
                await run_scan_cycle()
            else:
                if STATE.get("status") != "sleeping_idle":
                    STATE["status"] = "sleeping_idle"
                    STATE["last_log"] = "On-demand idle: waiting for client request..."
                    _log("No client activity recently; pausing background scan until client connects.")
                    gc.collect()
        except asyncio.CancelledError:
            break
        except Exception as e:
            _log(f"Scan loop error: {e}")
            STATE["status"] = "idle"
        await asyncio.sleep(30 if STATE.get("status") == "sleeping_idle" else SCAN_INTERVAL)


# ── Background Verify Loop ───────────────────────────────────────────────────
async def run_verify_cycle():
    """Fast healthcheck on current pool proxies using 1 shared sing-box per chunk."""
    if not WORKING_POOL or SCAN_LOCK.locked() or VERIFY_LOCK.locked():
        return

    singbox_bin = find_singbox()
    if not singbox_bin:
        return

    async with VERIFY_LOCK:
        async with POOL_LOCK:
            candidates = list(WORKING_POOL)
        if not candidates:
            return

        results = await probe_liveness_batch(
            candidates,
            singbox_bin,
            base_port=11900,
            chunk_size=VERIFY_CONCURRENCY,
            clean_check=CLEAN_CHECK,
        )

        probe_outcomes = {}
        for r in results:
            if isinstance(r, tuple) and len(r) == 3:
                p, is_alive, lat = r
                k = _proxy_sharding_key(p)
                if is_alive:
                    p["fail_count"] = 0
                    p["latency"] = lat
                    p["tested_at"] = time.time()
                    probe_outcomes[k] = (True, p)
                else:
                    p["fail_count"] = p.get("fail_count", 0) + 1
                    probe_outcomes[k] = (p["fail_count"] < 3, p)

        # Merge verification results while preserving newly scanned proxies added during probing
        async with POOL_LOCK:
            before_len = len(WORKING_POOL)
            updated_pool = []
            for cur in WORKING_POOL:
                k = _proxy_sharding_key(cur)
                if k in probe_outcomes:
                    keep, updated_item = probe_outcomes[k]
                    if keep:
                        updated_pool.append(updated_item)
                else:
                    updated_pool.append(cur)

            updated_pool.sort(key=lambda x: (-x.get("clean_score", 0), x.get("latency", 9999)))
            WORKING_POOL.clear()
            WORKING_POOL.extend(updated_pool[:MAX_POOL_SIZE])
            _recompute_pool_stats()
            pruned = max(0, before_len - len(WORKING_POOL))
            if pruned > 0:
                _log(f"Pool verification: pruned {pruned} confirmed dead proxies. {len(WORKING_POOL)} active remaining.")

        # Auto-refill pool if low
        if len(WORKING_POOL) < 8 and not SCAN_LOCK.locked():
            _log("Active pool low (< 8 nodes). Automatically triggering background scan to refill pool...")
            asyncio.create_task(run_scan_cycle())


async def verify_worker_loop():
    """Background runner for quick pool verification."""
    await asyncio.sleep(120)  # let first scan finish
    while True:
        try:
            if _is_on_demand_active():
                STATE["last_verify_time"] = time.time()
                await run_verify_cycle()
        except asyncio.CancelledError:
            break
        except Exception as e:
            _log(f"Verify loop error: {e}")
        await asyncio.sleep(VERIFY_INTERVAL)


# ── Web API Routes ───────────────────────────────────────────────────────────
routes = web.RouteTableDef()


@routes.get("/health")
async def health_handler(request: web.Request):
    if request.query.get("client", "").lower() in ("1", "true", "yes"):
        _mark_client_active("heartbeat")
    resi_cnt = sum(1 for p in WORKING_POOL if p.get("is_resi"))
    idle_sec = max(0, int(time.time() - float(STATE.get("last_client_seen", 0))))
    return web.json_response({
        "status": "ok",
        "worker_id": WORKER_ID,
        "total_workers": TOTAL_WORKERS,
        "pool_size": len(WORKING_POOL),
        "residential_count": resi_cnt,
        "datacenter_count": len(WORKING_POOL) - resi_cnt,
        "state": STATE["status"],
        "on_demand": ON_DEMAND,
        "idle_seconds": idle_sec,
        "sb_workers": SB_WORKERS,
        "concurrency": CONCURRENCY,
    })


@routes.get("/pool")
async def pool_handler(request: web.Request):
    """Returns vetted proxies in JSON. Supports ?country=HK, ?min_score=60, and ?resi=1 query filters."""
    _mark_client_active("/pool")
    country = request.query.get("country", "").strip().upper()
    try:
        min_sc = int(request.query.get("min_score", "0"))
    except ValueError:
        min_sc = 0
    resi = request.query.get("resi", "").lower() in ("true", "1", "yes")
    gt_only = request.query.get("gt", "").lower() in ("true", "1", "yes")

    async with POOL_LOCK:
        pool_copy = list(WORKING_POOL)

    filtered = pool_copy
    if country and country != "ALL":
        filtered = [p for p in filtered if p.get("country", "").upper() == country]
    if min_sc > 0:
        filtered = [p for p in filtered if p.get("clean_score", 0) >= min_sc]
    if resi:
        filtered = [p for p in filtered if p.get("is_resi")]
    if gt_only:
        filtered = [p for p in filtered if p.get("gt_login_ok")]

    return web.json_response({
        "worker_id": WORKER_ID,
        "total_workers": TOTAL_WORKERS,
        "count": len(filtered),
        "proxies": filtered,
    })


@routes.get("/next")
async def next_handler(request: web.Request):
    """Returns 1 best working proxy matching optional country, resi, and gt filters."""
    _mark_client_active("/next")
    country = request.query.get("country", "").strip().upper()
    resi = request.query.get("resi", "").lower() in ("true", "1", "yes")
    gt_only = request.query.get("gt", "").lower() in ("true", "1", "yes")
    async with POOL_LOCK:
        pool_copy = list(WORKING_POOL)

    filtered = pool_copy
    if country and country != "ALL":
        filtered = [p for p in filtered if p.get("country", "").upper() == country]
    if resi:
        filtered = [p for p in filtered if p.get("is_resi")]
    if gt_only:
        filtered = [p for p in filtered if p.get("gt_login_ok")]

    if not filtered:
        return web.json_response({"error": "No proxies available in pool"}, status=404)

    return web.json_response(filtered[0])


@routes.get("/sub")
async def sub_handler(request: web.Request):
    """Returns base64 encoded subscription format for Clash/v2rayN/Shadowrocket."""
    import base64
    async with POOL_LOCK:
        pool_copy = list(WORKING_POOL)

    uris = [p.get("raw_uri", "") for p in pool_copy if p.get("raw_uri")]
    content = "\n".join(uris)
    b64 = base64.b64encode(content.encode("utf-8")).decode("utf-8")
    return web.Response(text=b64, content_type="text/plain", charset="utf-8")


@routes.get("/stats")
async def stats_handler(request: web.Request):
    uptime_sec = int(time.time() - STATE["uptime_start"])
    return web.json_response({
        **STATE,
        "uptime_human": f"{uptime_sec // 3600}h {(uptime_sec % 3600) // 60}m {uptime_sec % 60}s",
    })


@routes.post("/scan")
async def trigger_scan_handler(request: web.Request):
    STATE["last_client_seen"] = time.time()
    if SCAN_LOCK.locked():
        return web.json_response({"status": "busy", "message": "Scan already running"}, status=409)
    asyncio.create_task(run_scan_cycle())
    return web.json_response({"status": "accepted", "message": "Scan cycle triggered"})


@routes.get("/")
async def index_handler(request: web.Request):
    """HTML Status Dashboard."""
    uptime_sec = int(time.time() - STATE["uptime_start"])
    uptime_str = f"{uptime_sec // 3600}h {(uptime_sec % 3600) // 60}m {uptime_sec % 60}s"
    
    resi_total = sum(1 for p in WORKING_POOL if p.get("is_resi"))
    dc_total = len(WORKING_POOL) - resi_total
    
    country_badges = "".join(
        f'<span class="badge country">{c}: {cnt}</span>'
        for c, cnt in sorted(STATE["country_counts"].items(), key=lambda x: -x[1])
    ) or '<span class="text-muted">None yet</span>'

    grade_badges = "".join(
        f'<span class="badge grade">{g}: {cnt}</span>'
        for g, cnt in sorted(STATE["grade_counts"].items())
    ) or '<span class="text-muted">None yet</span>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>vless2socks Cloud Worker #{WORKER_ID}</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a; color: #f8fafc; margin: 0; padding: 24px;
    }}
    .container {{ max-width: 900px; margin: 0 auto; }}
    .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; padding-bottom: 16px; margin-bottom: 24px; }}
    .title {{ font-size: 24px; font-weight: bold; color: #38bdf8; margin: 0; }}
    .status-pill {{
      padding: 6px 14px; border-radius: 9999px; font-weight: bold; font-size: 13px;
      background: #0284c7; color: #ffffff; text-transform: uppercase;
    }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }}
    .card {{ background: #1e293b; border-radius: 12px; padding: 18px; border: 1px solid #334155; }}
    .card-label {{ font-size: 13px; color: #94a3b8; text-transform: uppercase; margin-bottom: 6px; }}
    .card-val {{ font-size: 26px; font-weight: bold; color: #f1f5f9; }}
    .badge {{ display: inline-block; padding: 4px 10px; border-radius: 6px; font-size: 12px; font-weight: bold; margin: 2px 4px 2px 0; }}
    .badge.country {{ background: #0369a1; color: #e0f2fe; }}
    .badge.grade {{ background: #047857; color: #d1fae5; }}
    .text-muted {{ color: #64748b; font-style: italic; }}
    .links a {{
      display: inline-block; margin-right: 12px; color: #38bdf8; text-decoration: none; font-weight: 500;
      background: #1e293b; padding: 8px 14px; border-radius: 8px; border: 1px solid #334155;
    }}
    .links a:hover {{ background: #334155; }}
    .log-box {{
      background: #020617; border: 1px solid #1e293b; border-radius: 8px; padding: 12px;
      font-family: monospace; font-size: 13px; color: #a5f3fc; overflow-x: auto;
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1 class="title">vless2socks Cloud Worker #{WORKER_ID}</h1>
        <div style="font-size: 13px; color: #94a3b8; margin-top: 4px;">
          Distributed Fleet: Worker {WORKER_ID} of {TOTAL_WORKERS} | Anti-Duplication Active
        </div>
      </div>
      <div class="status-pill">{STATE["status"]}</div>
    </div>

    <div class="grid">
      <div class="card">
        <div class="card-label">Total Pool</div>
        <div class="card-val" style="color: #4ade80;">{STATE["active_pool_count"]}</div>
      </div>
      <div class="card">
        <div class="card-label">🏠 Residential (Grade A)</div>
        <div class="card-val" style="color: #38bdf8;">{resi_total}</div>
      </div>
      <div class="card">
        <div class="card-label">🏢 IP Biasa (Datacenter)</div>
        <div class="card-val" style="color: #facc15;">{dc_total}</div>
      </div>
      <div class="card">
        <div class="card-label">Uptime</div>
        <div class="card-val" style="font-size: 18px; margin-top: 4px;">{uptime_str}</div>
      </div>
    </div>

    <div class="grid">
      <div class="card" style="grid-column: span 2;">
        <div class="card-label">Countries in Active Pool</div>
        <div style="margin-top: 8px;">{country_badges}</div>
      </div>
      <div class="card" style="grid-column: span 2;">
        <div class="card-label">CleanIP Quality Grades</div>
        <div style="margin-top: 8px;">{grade_badges}</div>
      </div>
    </div>

    <div class="card" style="margin-bottom: 24px;">
      <div class="card-label">API Endpoints for Aegis Browser & Laptop Client</div>
      <div class="links" style="margin-top: 10px;">
        <a href="/pool" target="_blank">/pool (JSON Pool)</a>
        <a href="/next" target="_blank">/next (Best Proxy)</a>
        <a href="/sub" target="_blank">/sub (Raw Subscription)</a>
        <a href="/stats" target="_blank">/stats (Metrics)</a>
        <a href="/health" target="_blank">/health (Healthcheck)</a>
      </div>
    </div>

    <div class="card">
      <div class="card-label">Latest Worker Activity</div>
      <div class="log-box">{STATE["last_log"]}</div>
    </div>
  </div>
</body>
</html>
"""
    return web.Response(text=html, content_type="text/html", charset="utf-8")


# ── Application Factory & Startup ────────────────────────────────────────────
async def on_startup(app: web.Application):
    _log(f"Worker initialized on port {PORT}. Sing-box: {find_singbox()}")
    app["scan_task"] = asyncio.create_task(scan_worker_loop())
    app["verify_task"] = asyncio.create_task(verify_worker_loop())


async def on_cleanup(app: web.Application):
    _log("Worker shutting down...")
    tasks = [t for t in (app.get("scan_task"), app.get("verify_task")) if t]
    for t in tasks:
        t.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


def create_app() -> web.Application:
    app = web.Application()
    app.add_routes(routes)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    _log(f"Starting vless2socks Cloud Worker #{WORKER_ID}/{TOTAL_WORKERS} on port {PORT}...")
    app = create_app()
    web.run_app(app, host="0.0.0.0", port=PORT)
