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
    build_singbox_config,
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
) -> Optional[Dict[str, Any]]:
    """
    3-Stage Funnel testing for maximum speed & 100% accuracy:
      - Stage 1: Fast pre-flight TCP check on host:port (drops dead servers in <1.2s without sing-box)
      - Stage 2: Fast zero-byte 204 liveness probe via SOCKS5 (drops dead nodes in <2.0s without ip-api)
      - Stage 3: Deep inspection via ip-api.com (only for confirmed working proxies)
      - Stage 4: Optional UDP check (if requested)
    """
    server = proxy.get("server", "")
    server_port = proxy.get("server_port", 0)
    if not server or not server_port:
        return None

    # ── Stage 1: Fast Pre-flight TCP Check (No Subprocess Overhead) ──────────
    tcp_ok = await fast_tcp_check(server, server_port, timeout=1.2)
    if not tcp_ok:
        return None

    config = build_singbox_config(proxy, socks_port=port)
    if not config:
        return None

    sb = SingBoxProcess(singbox_path)
    try:
        started = sb.start(config, port)
        if not started:
            return None

        await asyncio.sleep(0.04)

        # ── Stage 2: Fast Liveness / Handshake Probe (Zero-byte 204) ────────
        probe_url = "http://www.google.com/generate_204" if clean_check else "http://cp.cloudflare.com/generate_204"
        probe_to = min(2.0, max_latency / 1000.0) if max_latency else 2.0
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

        # Residential Filter
        if resi_only and not is_resi:
            return None

        # CleanIP Purity Score Filter (e.g. min_score = 50)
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
    finally:
        sb.stop()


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
) -> List[Dict[str, Any]]:
    """
    Test a list of parsed proxy configs with 3-stage funnel pipeline.
    Stops early when max_results working proxies found.
    Returns list of working proxy dicts (all countries unless target_regions set).
    """
    singbox_path = find_singbox()
    if not singbox_path:
        raise RuntimeError("sing-box binary not found! Check singbox.py _SINGBOX_DEFAULT_PATHS.")

    target = set(r.upper() for r in target_regions) if target_regions else set()
    results = []
    checked = [0]
    stop_flag = [False]
    total = len(proxies)
    loop = asyncio.get_event_loop()

    # Smart priority: VLESS Reality > Trojan > Direct TCP > Hint Country match
    def _prio(p):
        score = 0
        sec = (p.get("security") or "").lower()
        ptype = (p.get("type") or "").lower()
        trans = (p.get("transport") or "tcp").lower()

        if sec == "reality":
            score += 35
        elif ptype == "trojan":
            score += 25
        elif trans == "tcp":
            score += 20
        elif trans == "ws":
            score -= 10

        if target:
            hint = (p.get("hint_country") or "").upper()
            name_u = (p.get("name", "") + " " + p.get("server", "")).upper()
            for t in target:
                if hint == t:
                    score += 60
                elif t in name_u:
                    score += 30
        return score

    shuffled = sorted(proxies, key=_prio, reverse=True)

    # Dedicated port queue: exactly concurrency ports, zero collisions
    port_queue: asyncio.Queue = asyncio.Queue()
    for i in range(concurrency):
        port_queue.put_nowait(_PORT_BASE + i)

    work_queue: asyncio.Queue = asyncio.Queue()
    for p in shuffled:
        work_queue.put_nowait(p)

    async def _worker():
        while not stop_flag[0]:
            try:
                proxy = work_queue.get_nowait()
            except asyncio.QueueEmpty:
                break

            port = await port_queue.get()
            try:
                res = await asyncio.wait_for(
                    test_one_proxy(
                        proxy, singbox_path, target, port, loop,
                        timeout=timeout, max_latency=max_latency,
                        resi_only=resi_only, clean_check=clean_check, udp_check=udp_check,
                        min_score=min_score,
                    ),
                    timeout=timeout + 1.2,
                )
            except Exception:
                res = None
            finally:
                port_queue.put_nowait(port)
                work_queue.task_done()

            key = _proxy_key(proxy)
            checked[0] += 1
            if on_tested_key:
                on_tested_key(key)
            if on_progress:
                on_progress(checked[0], total, res)
            if res:
                results.append(res)
                if max_results and len(results) >= max_results:
                    stop_flag[0] = True
                    while not work_queue.empty():
                        try:
                            work_queue.get_nowait()
                            work_queue.task_done()
                        except Exception:
                            break
                    break

    workers = [asyncio.create_task(_worker()) for _ in range(concurrency)]
    try:
        await asyncio.wait_for(asyncio.gather(*workers, return_exceptions=True), timeout=360.0)
    except asyncio.TimeoutError:
        stop_flag[0] = True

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
