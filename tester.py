"""
tester.py - Test V2Ray/VLESS/VMess/Trojan proxies via sing-box, filter by country.
Each proxy gets a temporary sing-box instance on a random port, then we do an IP check.
"""
import asyncio
import random
import time
from typing import List, Dict, Any, Optional, Callable

from singbox import (
    find_singbox,
    build_outbound,
    build_singbox_config,
    build_multi_singbox_config,
    SingBoxProcess,
    check_ip_via_socks,
    check_google_clean,
    check_liveness_socks,
    fast_tcp_check,
    sync_check_udp,
)

_PORT_BASE = 10900
_PORT_RANGE = 500
_DEFAULT_CONCURRENCY = 15


def _proxy_key(proxy: Dict) -> str:
    """Unique key for a proxy config."""
    return f"{proxy.get('type','?')}|{proxy.get('server','')}|{proxy.get('server_port',0)}|{proxy.get('uuid', proxy.get('password', ''))}"


def _get_test_port(idx: int) -> int:
    return _PORT_BASE + (idx % _PORT_RANGE)


async def _probe_bound_socks_port(
    proxy: Dict[str, Any],
    port: int,
    target_regions: set,
    loop: asyncio.AbstractEventLoop,
    timeout: float = 4.0,
    max_latency: int = 1000,
    resi_only: bool = False,
    clean_check: bool = False,
    udp_check: bool = False,
    min_score: int = 0,
) -> Optional[Dict[str, Any]]:
    """Runs Stages 2-4 against an already-running local SOCKS5 port."""
    probe_url = "http://www.google.com/generate_204" if clean_check else "http://cp.cloudflare.com/generate_204"
    probe_to = max(2.5, min(timeout, (max_latency / 1000.0) + 1.0)) if max_latency else max(2.5, timeout)
    is_alive, live_lat = await check_liveness_socks(port, url=probe_url, timeout=probe_to)
    if not is_alive:
        return None

    if max_latency and live_lat > max_latency:
        return None

    # ── Stage 3: Deep Quality Inspection (ip-api.com) ────────────────────
    result = await check_ip_via_socks(port, timeout=3.0)
    if not result:
        return None

    cc = result.get("country_code", "").upper()
    ip = result.get("ip", "")

    if target_regions and cc not in target_regions:
        return None

    is_resi = result.get("is_resi", False)
    isp = result.get("isp", "")
    org = result.get("org", "")

    if resi_only and not is_resi:
        return None

    clean_score = result.get("clean_score", 50)
    clean_grade = result.get("clean_grade", "C")
    if min_score > 0 and clean_score < min_score:
        return None

    # ── Stage 4: Optional UDP Check (Gaming/VoIP) ────────────────────────
    udp_latency = 0
    if udp_check:
        udp_ok, udp_latency = await loop.run_in_executor(None, sync_check_udp, port, 2.0)
        if not udp_ok:
            return None

    return {
        **proxy,
        "country": cc,
        "exit_ip": ip,
        "city": result.get("city", ""),
        "region": result.get("region", ""),
        "timezone": result.get("timezone", ""),
        "clean_score": clean_score,
        "clean_grade": clean_grade,
        "risk_est": result.get("risk_est", ""),
        "isp": isp or org or cc,
        "is_resi": is_resi,
        "ip_type": "RESI" if is_resi else "DC",
        "tested_at": time.time(),
        "latency": live_lat,
        "udp_latency": udp_latency,
    }


async def test_one_proxy(
    proxy: Dict[str, Any],
    singbox_path: str,
    target_regions: set,
    port: int,
    loop: asyncio.AbstractEventLoop,
    timeout: float = 4.0,
    max_latency: int = 1000,
    resi_only: bool = False,
    clean_check: bool = False,
    udp_check: bool = False,
    min_score: int = 0,
    skip_tcp_check: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    3-Stage Funnel testing for a single proxy via one non-blocking sing-box instance.
    """
    server = proxy.get("server", "")
    server_port = proxy.get("server_port", 0)
    if not server or not server_port:
        return None

    if not skip_tcp_check:
        tcp_ok = await fast_tcp_check(server, server_port, timeout=1.0)
        if not tcp_ok:
            return None

    config = build_singbox_config(proxy, socks_port=port)
    if not config:
        return None

    sb = SingBoxProcess(singbox_path)
    try:
        started = await sb.async_start(config, port)
        if not started:
            return None

        await asyncio.sleep(0.05)
        return await _probe_bound_socks_port(
            proxy,
            port,
            target_regions,
            loop,
            timeout=timeout,
            max_latency=max_latency,
            resi_only=resi_only,
            clean_check=clean_check,
            udp_check=udp_check,
            min_score=min_score,
        )
    finally:
        await asyncio.shield(sb.async_stop())


async def probe_liveness_batch(
    proxies: List[Dict[str, Any]],
    singbox_path: str,
    base_port: int = 11900,
    chunk_size: int = 15,
    clean_check: bool = False,
) -> List[tuple]:
    """
    Verifies liveness of existing pool proxies using 1 shared sing-box process per chunk
    instead of spawning N simultaneous sing-box processes. Falls back to bisecting on startup failure.
    Returns list of (proxy, is_alive, latency_ms).
    """
    outcomes: List[tuple] = []

    async def _run_chunk(chunk: List[Dict[str, Any]]) -> None:
        if not chunk:
            return
        slot_pairs = [(base_port + i, p) for i, p in enumerate(chunk)]
        valid_pairs = [(port, p) for port, p in slot_pairs if build_outbound(p)]
        invalid_proxies = [p for _, p in slot_pairs if not build_outbound(p)]
        for p in invalid_proxies:
            outcomes.append((p, False, 0))
        if not valid_pairs:
            return

        cfg = build_multi_singbox_config(valid_pairs)
        if not cfg:
            for _, p in valid_pairs:
                outcomes.append((p, False, 0))
            return

        sb = SingBoxProcess(singbox_path)
        started = False
        try:
            started = await sb.async_start(cfg, valid_pairs[0][0])
            if not started:
                await sb.async_stop()
                if len(valid_pairs) > 1:
                    mid = len(valid_pairs) // 2
                    await _run_chunk([p for _, p in valid_pairs[:mid]])
                    await _run_chunk([p for _, p in valid_pairs[mid:]])
                else:
                    outcomes.append((valid_pairs[0][1], False, 0))
                return

            await asyncio.sleep(0.05)

            async def _probe_one(port: int, item: Dict[str, Any]):
                probe_url = "http://www.google.com/generate_204" if clean_check else "http://cp.cloudflare.com/generate_204"
                is_alive, lat = await check_liveness_socks(port, url=probe_url, timeout=4.0)
                if not is_alive:
                    is_alive, lat = await check_liveness_socks(port, url="http://cp.cloudflare.com/generate_204", timeout=3.0)
                return (item, is_alive, lat)

            res_list = await asyncio.gather(
                *[_probe_one(port, p) for port, p in valid_pairs],
                return_exceptions=True,
            )
            for idx, r in enumerate(res_list):
                if isinstance(r, tuple) and len(r) == 3:
                    outcomes.append(r)
                else:
                    outcomes.append((valid_pairs[idx][1], False, 0))
        finally:
            await sb.async_stop()

    step = max(1, min(int(chunk_size), 20))
    for i in range(0, len(proxies), step):
        await _run_chunk(proxies[i : i + step])
    return outcomes


def proxy_priority(proxy: Dict[str, Any], target_regions: set | None = None) -> int:
    """Scores a proxy candidate so Reality/Trojan/TCP and target-region hints run first."""
    score = 0
    sec = (proxy.get("security") or "").lower()
    ptype = (proxy.get("type") or "").lower()
    trans = (proxy.get("transport") or "tcp").lower()

    if sec == "reality":
        score += 35
    elif ptype == "trojan":
        score += 25
    elif trans == "tcp":
        score += 20
    elif trans == "ws":
        score -= 10

    if target_regions:
        hint = (proxy.get("hint_country") or "").upper()
        name_u = (proxy.get("name", "") + " " + proxy.get("server", "")).upper()
        for t in target_regions:
            if hint == t:
                score += 60
            elif t in name_u:
                score += 30
    return score


async def test_batch(
    proxies: List[Dict[str, Any]],
    target_regions: List[str] | None = None,
    concurrency: int = _DEFAULT_CONCURRENCY,
    timeout: float = 4.0,
    max_latency: int = 1000,
    resi_only: bool = False,
    clean_check: bool = False,
    udp_check: bool = False,
    min_score: int = 0,
    on_progress: Optional[Callable] = None,   # (checked, total, result_or_None)
    on_tested_key: Optional[Callable] = None, # (proxy_key) — called after each test (pass or fail)
    max_results: int | None = None,           # stop early when this many found
    preserve_order: bool = False,             # keep caller's rotated queue order instead of re-sorting
    tcp_concurrency: int = 120,               # high-concurrency lightweight Stage 1 TCP pre-checks
    batch_timeout: float = 360.0,             # max seconds for batch testing
) -> List[Dict[str, Any]]:
    """
    Test a list of parsed proxy configs with a streaming 2-stage pipeline:
      1) High-concurrency lightweight TCP pre-checks drop dead hosts fast without sing-box
      2) Dedicated sing-box workers inspect only TCP-reachable nodes
    Stops early when max_results working proxies are found or batch_timeout expires.
    """
    singbox_path = find_singbox()
    if not singbox_path:
        raise RuntimeError("sing-box binary not found! Check singbox.py _SINGBOX_DEFAULT_PATHS.")

    target = set(r.upper() for r in target_regions) if target_regions else set()
    results = []
    checked = [0]
    stop_flag = [False]
    tcp_all_done = [False]
    total = len(proxies)
    if total == 0:
        return results
    loop = asyncio.get_event_loop()

    ordered = list(proxies) if preserve_order else sorted(
        proxies, key=lambda p: proxy_priority(p, target), reverse=True
    )

    work_queue: asyncio.Queue = asyncio.Queue()
    for p in ordered:
        work_queue.put_nowait(p)

    # Bounded buffer keeps Stage 1 TCP checks ahead of sing-box without excessive memory
    alive_queue: asyncio.Queue = asyncio.Queue(maxsize=max(concurrency * 3, 40))
    num_tcp_workers = min(max(1, tcp_concurrency), total)
    tcp_active = [num_tcp_workers]

    def _record_outcome(proxy_item: Dict[str, Any], res: Optional[Dict[str, Any]]):
        key = _proxy_key(proxy_item)
        checked[0] += 1
        if on_tested_key:
            on_tested_key(key)
        if on_progress:
            on_progress(checked[0], total, res)
        if res:
            results.append(res)
            if max_results and len(results) >= max_results:
                stop_flag[0] = True

    async def _tcp_worker():
        try:
            while not stop_flag[0]:
                try:
                    proxy = work_queue.get_nowait()
                except asyncio.QueueEmpty:
                    break

                server = proxy.get("server", "")
                server_port = proxy.get("server_port", 0)
                tcp_ok = False
                if server and server_port:
                    tcp_ok = await fast_tcp_check(server, server_port, timeout=1.0)

                if not tcp_ok:
                    _record_outcome(proxy, None)
                    continue

                while not stop_flag[0]:
                    try:
                        alive_queue.put_nowait(proxy)
                        break
                    except asyncio.QueueFull:
                        await asyncio.sleep(0.05)
        finally:
            tcp_active[0] -= 1
            if tcp_active[0] <= 0:
                tcp_all_done[0] = True

    chunk_size = max(1, min(int(concurrency), 20))
    overall_step_timeout = max(timeout + 3.5, 7.0)

    async def _run_sb_chunk(items: List[Dict[str, Any]]):
        if not items or stop_flag[0]:
            return

        valid_pairs = []
        for idx, p in enumerate(items):
            if build_outbound(p):
                valid_pairs.append((_PORT_BASE + idx, p))
            else:
                _record_outcome(p, None)

        if not valid_pairs or stop_flag[0]:
            return

        cfg = build_multi_singbox_config(valid_pairs)
        if not cfg:
            for _, p in valid_pairs:
                _record_outcome(p, None)
            return

        sb = SingBoxProcess(singbox_path)
        try:
            started = await sb.async_start(cfg, valid_pairs[0][0])
            if not started:
                await sb.async_stop()
                if len(valid_pairs) > 1:
                    mid = len(valid_pairs) // 2
                    await _run_sb_chunk([p for _, p in valid_pairs[:mid]])
                    await _run_sb_chunk([p for _, p in valid_pairs[mid:]])
                else:
                    _record_outcome(valid_pairs[0][1], None)
                return

            await asyncio.sleep(0.05)

            async def _probe_slot(port: int, item: Dict[str, Any]):
                if stop_flag[0]:
                    return
                res = None
                try:
                    res = await asyncio.wait_for(
                        _probe_bound_socks_port(
                            item,
                            port,
                            target,
                            loop,
                            timeout=timeout,
                            max_latency=max_latency,
                            resi_only=resi_only,
                            clean_check=clean_check,
                            udp_check=udp_check,
                            min_score=min_score,
                        ),
                        timeout=overall_step_timeout,
                    )
                except Exception:
                    res = None
                _record_outcome(item, res)

            await asyncio.gather(
                *[_probe_slot(port, p) for port, p in valid_pairs],
                return_exceptions=True,
            )
        finally:
            await sb.async_stop()

    async def _sb_chunk_worker():
        while not stop_flag[0]:
            chunk: List[Dict[str, Any]] = []
            try:
                first = await asyncio.wait_for(alive_queue.get(), timeout=0.35)
                chunk.append(first)
                alive_queue.task_done()
            except asyncio.TimeoutError:
                if tcp_all_done[0] and alive_queue.empty():
                    break
                continue

            # Gather up to chunk_size items into a single sing-box instance (cuts RAM 15x-20x)
            deadline = loop.time() + 0.15
            while len(chunk) < chunk_size and not stop_flag[0]:
                try:
                    nxt = alive_queue.get_nowait()
                    chunk.append(nxt)
                    alive_queue.task_done()
                except asyncio.QueueEmpty:
                    if tcp_all_done[0] or loop.time() >= deadline:
                        break
                    await asyncio.sleep(0.02)

            await _run_sb_chunk(chunk)

    tcp_tasks = [asyncio.create_task(_tcp_worker()) for _ in range(num_tcp_workers)]
    sb_tasks = [asyncio.create_task(_sb_chunk_worker())]
    all_tasks = tcp_tasks + sb_tasks
    try:
        await asyncio.wait_for(asyncio.gather(*all_tasks, return_exceptions=True), timeout=batch_timeout)
    except (asyncio.TimeoutError, asyncio.CancelledError):
        stop_flag[0] = True
        for t in all_tasks:
            if not t.done():
                t.cancel()
        await asyncio.shield(asyncio.gather(*all_tasks, return_exceptions=True))
        if not isinstance(sys.exc_info()[1], asyncio.TimeoutError):
            raise

    # Sort residential first, then lowest latency
    results.sort(key=lambda x: (0 if x.get("is_resi") else 1, x.get("latency", 9999)))
    return results


if __name__ == "__main__":
    import sys
    sys.path.insert(0, ".")

    async def main():
        from scraper import scrape_all
        print("Scraping configs...")
        all_proxies = await scrape_all()
        print(f"Got {len(all_proxies)} total configs. Testing for HK exit IPs (5 workers, stop at 5)...")

        def progress(checked, total, result):
            if result:
                print(f"  ✅ [{result['country']}] {result.get('exit_ip','')}  {result['server']}:{result['server_port']}")
            else:
                print(f"\r  [{checked}/{total}]", end="", flush=True)

        working = await test_batch(
            all_proxies,
            target_regions=["HK"],
            concurrency=5,
            timeout=12.0,
            on_progress=progress,
            max_results=5,
        )
        print(f"\n\nDone — found {len(working)} HK proxies")
        for p in working:
            print(f"  [{p['country']}] {p.get('exit_ip','?')}  via {p['server']}:{p['server_port']}  [{p['type']}]")

    asyncio.run(main())
