"""
main.py - vless2socks: Interactive proxy manager
Scrapes free V2Ray/VLESS/VMess/Trojan configs, tests via sing-box, exposes as SOCKS5.

Behaviour:
  - Pool target = 10 working proxies; scan stops when reached
  - Auto-refill pool in background when pool drops below 5
  - N/Enter = switch to next proxy (no blacklist)
  - B       = blacklist current proxy + exit IP, switch to next
  - R       = re-scrape from GitHub and re-scan

Usage:
  python main.py              # Interactive region menu
  python main.py --region HK  # Hong Kong only
  python main.py --region ALL # All countries
"""
import os, sys, json, asyncio, argparse, time, warnings
warnings.filterwarnings("ignore")
from typing import Optional, List, Dict, Any, Set

if sys.platform == "win32":
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    except Exception:
        pass

from singbox import find_singbox, build_singbox_config, SingBoxProcess, check_ip_via_socks, kill_port

POOL_FILE      = os.path.join(os.path.dirname(__file__), "pool.json")
BLACKLIST_FILE = os.path.join(os.path.dirname(__file__), "blacklist.json")
SINGBOX_PATH   = find_singbox()
SOCKS_PORT     = 1069
POOL_TARGET    = 10   # fill pool up to this
POOL_REFILL_AT = 5    # auto-refill when pool drops below this
DEFAULT_MAX_LATENCY = 1000 # max ping threshold in ms

FLAGS = {"ID":"🇮🇩","HK":"🇭🇰","SG":"🇸🇬","MY":"🇲🇾","JP":"🇯🇵","US":"🇺🇸","DE":"🇩🇪","NL":"🇳🇱","FR":"🇫🇷","GB":"🇬🇧","AU":"🇦🇺","CA":"🇨🇦","KR":"🇰🇷"}

def flag(cc: str) -> str:
    return FLAGS.get(cc.upper(), "🌐")


# ── Proxy key ─────────────────────────────────────────────────────────────────
def _proxy_key(proxy: Dict) -> str:
    return f"{proxy.get('type','?')}|{proxy.get('server','')}|{proxy.get('server_port',0)}|{proxy.get('uuid', proxy.get('password', ''))}"


# ── Persistence ───────────────────────────────────────────────────────────────
def load_pool() -> List[Dict]:
    try:
        return json.load(open(POOL_FILE, encoding="utf-8")) if os.path.isfile(POOL_FILE) else []
    except Exception:
        return []

def save_pool(pool: List[Dict]):
    with open(POOL_FILE, "w", encoding="utf-8") as f:
        json.dump(pool, f, indent=2, ensure_ascii=False)

def load_blacklist():
    try:
        if os.path.isfile(BLACKLIST_FILE):
            d = json.load(open(BLACKLIST_FILE, encoding="utf-8"))
            return set(d.get("keys", [])), set(d.get("ips", []))
    except Exception:
        pass
    return set(), set()

def save_blacklist(keys: Set[str], ips: Set[str]):
    with open(BLACKLIST_FILE, "w", encoding="utf-8") as f:
        json.dump({"keys": sorted(keys), "ips": sorted(ips)}, f, indent=2)


# ── App State ─────────────────────────────────────────────────────────────────
class AppState:
    def __init__(
        self,
        regions: List[str],
        max_latency: int = DEFAULT_MAX_LATENCY,
        resi_only: bool = False,
        clean_check: bool = False,
        udp_check: bool = False,
        workers: int = 15,
        port: int = SOCKS_PORT,
        browser_mode: bool = False,
        min_score: int = 0,
    ):
        self.regions = regions
        self.max_latency = max_latency
        self.resi_only = resi_only
        self.clean_check = clean_check
        self.udp_check = udp_check
        self.workers = workers
        self.port = port
        self.browser_mode = browser_mode
        self.min_score = min_score
        self.pool: List[Dict] = []
        self.pool_idx: int = 0
        self.configs_all: List[Dict] = []   # all scraped configs (from last scrape)
        self.tested_keys: Set[str] = set()  # keys of configs already tested this session
        self.blacklist_keys: Set[str] = set()
        self.blacklist_ips: Set[str] = set()
        self.scanning = False
        self.active_proxy: Optional[Dict] = None
        self.active_sb: Optional[SingBoxProcess] = None
        self.exit_ip: Optional[str] = None
        self.exit_cc: Optional[str] = None
        self.exit_city: Optional[str] = None
        self.exit_timezone: Optional[str] = None
        self.exit_risk: Optional[str] = None
        self.exit_score: Optional[int] = None
        self.exit_grade: Optional[str] = None
        self.status_msg = "Ready"

    def get_active(self) -> Optional[Dict]:
        if not self.pool:
            return None
        self.pool_idx = max(0, min(self.pool_idx, len(self.pool) - 1))
        return self.pool[self.pool_idx]

    def advance(self):
        if self.pool:
            self.pool_idx = (self.pool_idx + 1) % len(self.pool)

    def remove_current(self):
        """Remove current proxy from pool."""
        if self.pool and self.pool_idx < len(self.pool):
            self.pool.pop(self.pool_idx)
            if self.pool_idx >= len(self.pool):
                self.pool_idx = 0

    def untested_count(self) -> int:
        return sum(
            1 for c in self.configs_all
            if _proxy_key(c) not in self.tested_keys
            and _proxy_key(c) not in self.blacklist_keys
        )

    def untested_configs(self) -> List[Dict]:
        return [
            c for c in self.configs_all
            if _proxy_key(c) not in self.tested_keys
            and _proxy_key(c) not in self.blacklist_keys
        ]


# ── sing-box process ──────────────────────────────────────────────────────────
def start_proxy(state: AppState, proxy: Dict) -> bool:
    if state.active_sb:
        state.active_sb.stop()
        state.active_sb = None
    if not SINGBOX_PATH:
        return False
    port = getattr(state, "port", SOCKS_PORT)
    kill_port(port)
    config = build_singbox_config(proxy, socks_port=port)
    if not config:
        return False
    sb = SingBoxProcess(SINGBOX_PATH)
    ok = sb.start(config, port)
    if ok:
        state.active_sb = sb
        state.active_proxy = proxy
    return ok


async def check_active_ip(state: AppState):
    await asyncio.sleep(0.3)
    state.exit_ip = None
    state.exit_cc = None
    state.exit_city = None
    state.exit_timezone = None
    state.exit_risk = None
    state.exit_score = None
    state.exit_grade = None
    port = getattr(state, "port", SOCKS_PORT)
    result = await check_ip_via_socks(port, timeout=5.0)
    if result:
        state.exit_ip = result.get("ip")
        state.exit_cc = result.get("country_code", "").upper()
        state.exit_city = result.get("city", "")
        state.exit_timezone = result.get("timezone", "")
        state.exit_risk = result.get("risk_est", "")
        state.exit_score = result.get("clean_score", 50)
        state.exit_grade = result.get("clean_grade", "C")


# ── Dashboard ─────────────────────────────────────────────────────────────────
def print_dashboard(state: AppState):
    os.system("cls" if os.name == "nt" else "clear")
    region_label = "+".join(state.regions) if "ALL" not in state.regions else "ALL"
    port = getattr(state, "port", SOCKS_PORT)
    print("=" * 68)
    if getattr(state, "browser_mode", False):
        print(f"  🌐 vless2socks  —  AEGIS BROWSER / ANTI-DETECT MODE ({region_label})")
    else:
        print(f"  🌐 vless2socks  —  {region_label}")
    resi_str = "🏡RESI-ONLY" if state.resi_only else "ALL-IP"
    clean_str = " | 🛡️CLEAN" if state.clean_check else ""
    udp_str = " | 🎮UDP" if state.udp_check else " | 🌐TCP-ONLY(Web)"
    score_filter_str = f" | 🛡️SCORE≥{state.min_score}" if state.min_score > 0 else ""
    print(f"  Listener : socks5://127.0.0.1:{port}  |  Ping: <{state.max_latency}ms  |  {resi_str}{clean_str}{udp_str}{score_filter_str}")

    cc_counts = {}
    for p in state.pool:
        cc = p.get("country", "?")
        cc_counts[cc] = cc_counts.get(cc, 0) + 1
    pool_detail = "  ".join(f"{flag(cc)}{cc}={n}" for cc, n in sorted(cc_counts.items()))
    untested = state.untested_count()
    print(f"  Pool     : {len(state.pool)}/{POOL_TARGET}  ({pool_detail or 'empty'})  untested={untested}")

    bl_count = len(state.blacklist_keys)
    if bl_count:
        print(f"  Blacklist: {bl_count} proxies  |  {len(state.blacklist_ips)} exit IPs")

    if state.active_proxy:
        p = state.active_proxy
        cc = p.get("country", "?")
        type_tag = "🏡[RESI]" if p.get("is_resi") else "🏢[DC]  "
        isp = (p.get("isp") or "")[:20]
        isp_str = f" ({isp})" if isp else ""
        exit_str = f"  🔎{type_tag} {flag(cc)}{state.exit_ip}{isp_str}" if state.exit_ip else ""
        sb_ok = "▶" if (state.active_sb and state.active_sb.is_running()) else "⚠"
        print(f"  Active{sb_ok}  : [{p['type'].upper()}] {p['server']}:{p['server_port']}{exit_str}")

        # Aegis Anti-Detect Details: City, Timezone, CleanIP Purity Score
        if state.exit_ip:
            city_str = f"{state.exit_city}, " if state.exit_city else ""
            tz_str = state.exit_timezone or p.get("timezone", "-")
            score_val = state.exit_score or p.get("clean_score", 50)
            grade_val = state.exit_grade or p.get("clean_grade", "C")
            grade_icon = "🟢" if grade_val in ("A", "B") else ("🟡" if grade_val == "C" else "🔴")
            min_info = f" (Min Target: ≥{state.min_score})" if state.min_score > 0 else ""
            print(f"  Aegis Geo: 📍 {city_str}{cc}  |  🕒 Timezone: {tz_str}")
            print(f"  CleanIP  : {grade_icon} Grade {grade_val} · Purity Score {score_val}/100{min_info}")
    else:
        print(f"  Active   : (none)")

    print(f"  Status   : {state.status_msg}")
    print("=" * 68)
    print("  N=next  B=blacklist  R=scan  RESI=toggle  CLEAN=toggle  SC=score≥50  BR=browser  Q=quit")
    print("=" * 68)

    if not state.pool:
        print(f"\n  ⚠️  Pool kosong! Tekan R untuk scan.\n")
    else:
        print(f"\n  Pool ({len(state.pool)} proxies):")
        for i, p in enumerate(state.pool[:12]):
            cc = p.get("country", "?")
            exit_ip = p.get("exit_ip", "")
            latency = p.get("latency", 0)
            lat_str = f"{latency}ms" if latency else "?"
            marker = "▶" if i == state.pool_idx else " "
            type_tag = "🏠[RESI]" if p.get("is_resi") else "🏢[DC]  "
            isp = (p.get("isp") or "")[:18]
            print(f"  {marker} {i+1:2d}. {type_tag} [{cc}]{flag(cc)} {exit_ip:<16}  {isp:<18}  {lat_str}")
        if len(state.pool) > 12:
            print(f"  ... +{len(state.pool)-12} more")
        print()


# ── Auto-refresh during scan ──────────────────────────────────────────────────
async def _refresh_loop(state: AppState):
    while state.scanning:
        await asyncio.sleep(3)
        if state.scanning:
            print_dashboard(state)


# ── Scan ──────────────────────────────────────────────────────────────────────
async def run_scan(state: AppState, loop, re_scrape: bool = False):
    """Scan configs until pool reaches POOL_TARGET or all configs exhausted."""
    if state.scanning:
        return
    state.scanning = True
    refresh_task = asyncio.ensure_future(_refresh_loop(state))

    try:
        # 1. Scrape if needed
        if re_scrape or not state.configs_all:
            state.status_msg = "🔍 Scraping from GitHub..."
            print_dashboard(state)
            from scraper import scrape_all
            state.configs_all = await scrape_all()
            state.tested_keys = set()
            state.status_msg = f"📋 Got {len(state.configs_all)} configs"

        # 2. Get untested & non-blacklisted
        remaining = state.untested_configs()
        if not remaining:
            state.status_msg = "⚠️ Semua config sudah dites. Tekan R untuk scrape ulang."
            return

        need = POOL_TARGET - len(state.pool)
        if need <= 0:
            state.status_msg = f"Pool sudah penuh ({len(state.pool)}/{POOL_TARGET})."
            return

        state.status_msg = f"🔬 Testing {len(remaining)} configs (cari {need} lagi)..."

        from tester import test_batch
        target = state.regions if "ALL" not in state.regions else None

        def on_progress(checked, total, result):
            if result:
                if result.get("exit_ip") not in state.blacklist_ips:
                    r_key = _proxy_key(result)
                    if not any(_proxy_key(p) == r_key for p in state.pool):
                        state.pool.append(result)
                        state.pool.sort(key=lambda x: x.get("latency", 9999))
                        save_pool(state.pool)
                        # Auto-start first proxy found if none active
                        if not state.active_sb or not state.active_sb.is_running():
                            p_first = state.get_active()
                            if p_first:
                                start_proxy(state, p_first)
                cc = result.get("country", "?")
                lat = result.get("latency", 0)
                type_tag = "🏠[RESI]" if result.get("is_resi") else "🏢[DC]"
                isp = (result.get("isp") or "")[:16]
                isp_str = f" {isp}" if isp else ""
                state.status_msg = (
                    f"🔬 {checked}/{total} — ✅ {type_tag} {flag(cc)}{cc} {result.get('exit_ip','')}{isp_str} ({lat}ms)  "
                    f"[pool {len(state.pool)}/{POOL_TARGET}]"
                )
            else:
                state.status_msg = (
                    f"🔬 {checked}/{total} — pool {len(state.pool)}/{POOL_TARGET}  "
                    f"(untested={total-checked})"
                )

        def on_tested(key: str):
            state.tested_keys.add(key)

        working = await test_batch(
            remaining,
            target_regions=target,
            concurrency=state.workers,
            timeout=4.0,
            max_latency=state.max_latency,
            resi_only=state.resi_only,
            clean_check=state.clean_check,
            udp_check=state.udp_check,
            min_score=state.min_score,
            on_progress=on_progress,
            on_tested_key=on_tested,
            max_results=need,
        )

        id_c = sum(1 for p in state.pool if p.get("country") == "ID")
        hk_c = sum(1 for p in state.pool if p.get("country") == "HK")

        if working:
            state.status_msg = (
                f"✅ Pool: {len(state.pool)}/{POOL_TARGET}  "
                f"(ID={id_c} HK={hk_c})  untested={state.untested_count()}"
            )
            # Auto-activate first if none active
            if not state.active_sb or not state.active_sb.is_running():
                proxy = state.get_active()
                if proxy:
                    ok = start_proxy(state, proxy)
                    if ok:
                        await check_active_ip(state)
                        if state.exit_ip:
                            cc2 = state.exit_cc or "?"
                            state.status_msg += f"  exit={flag(cc2)}{state.exit_ip}"
        else:
            if len(state.pool) == 0:
                state.status_msg = "⚠️ Tidak ada proxy working di region ini. Coba ALL atau HK."
            else:
                state.status_msg = f"Pool: {len(state.pool)}/{POOL_TARGET} — tidak ada tambahan baru."

    except Exception as e:
        import traceback
        state.status_msg = f"❌ Error: {e}"
    finally:
        state.scanning = False
        refresh_task.cancel()
        try:
            await refresh_task
        except asyncio.CancelledError:
            pass
        print_dashboard(state)


# ── Pool Monitor (auto-refill & auto-sync) ──────────────────────────────────
async def _pool_monitor(state: AppState, loop):
    """Background: auto-refill pool when < POOL_REFILL_AT and periodic auto-resync from GitHub every 30m."""
    state._last_sync_time = time.time()
    await asyncio.sleep(20)  # wait before first check
    while True:
        await asyncio.sleep(15)
        now = time.time()
        periodic_sync = (now - getattr(state, "_last_sync_time", now)) >= 1800  # 30 mins
        need_refill = len(state.pool) < POOL_REFILL_AT
        has_untested = state.untested_count() > 0

        if not state.scanning:
            if periodic_sync or need_refill:
                re_scrape = periodic_sync or not has_untested
                state._last_sync_time = now
                reason = "periodic 30m" if periodic_sync else f"pool={len(state.pool)}<{POOL_REFILL_AT}"
                state.status_msg = f"🔄 Auto-Sync: Mengambil config fresh dari GitHub ({reason})..."
                print_dashboard(state)
                asyncio.ensure_future(run_scan(state, loop, re_scrape=re_scrape))


# ── Blacklist ─────────────────────────────────────────────────────────────────
async def blacklist_current(state: AppState):
    """Blacklist active proxy + exit IP, switch to next."""
    if not state.pool:
        state.status_msg = "⚠️ Pool kosong, tidak ada yang di-blacklist."
        return

    proxy = state.get_active()
    if not proxy:
        state.status_msg = "⚠️ Tidak ada proxy aktif."
        return

    key = _proxy_key(proxy)
    state.blacklist_keys.add(key)
    if state.exit_ip:
        state.blacklist_ips.add(state.exit_ip)
        bl_info = f"{proxy.get('server')} + exit {state.exit_ip}"
    else:
        bl_info = proxy.get("server", "?")

    save_blacklist(state.blacklist_keys, state.blacklist_ips)
    state.remove_current()
    save_pool(state.pool)  # simpan pool setelah hapus proxy yang diblacklist

    # Try next
    next_proxy = state.get_active()
    if next_proxy:
        ok = start_proxy(state, next_proxy)
        if ok:
            state.status_msg = f"🚫 Blacklisted {bl_info} — checking next..."
            print_dashboard(state)
            await check_active_ip(state)
            if state.exit_ip:
                cc = state.exit_cc or "?"
                state.status_msg = f"🚫 Blacklisted → ✅ {flag(cc)}{state.exit_ip}"
            else:
                state.status_msg = f"🚫 Blacklisted → proxy aktif (IP check gagal)"
        else:
            state.status_msg = f"🚫 Blacklisted {bl_info} — gagal start proxy berikutnya"
    else:
        if state.active_sb:
            state.active_sb.stop()
            state.active_sb = None
        state.active_proxy = None
        state.exit_ip = None
        state.status_msg = f"🚫 Blacklisted {bl_info} — pool kosong, scan otomatis..."


# ── Main loop ─────────────────────────────────────────────────────────────────
async def main_async(
    regions: List[str],
    max_latency: int = DEFAULT_MAX_LATENCY,
    resi_only: bool = False,
    clean_check: bool = False,
    udp_check: bool = False,
    workers: int = 15,
    port: int = SOCKS_PORT,
    browser_mode: bool = False,
    min_score: int = 0,
):
    state = AppState(
        regions,
        max_latency=max_latency,
        resi_only=resi_only,
        clean_check=clean_check,
        udp_check=udp_check,
        workers=workers,
        port=port,
        browser_mode=browser_mode,
        min_score=min_score,
    )
    state.blacklist_keys, state.blacklist_ips = load_blacklist()
    state.pool = load_pool()

    # Filter loaded pool to current regions, latency & exclude blacklist
    if state.pool:
        state.pool = [
            p for p in state.pool
            if _proxy_key(p) not in state.blacklist_keys
            and p.get("exit_ip") not in state.blacklist_ips
            and ("ALL" in regions or p.get("country", "").upper() in regions)
            and p.get("latency", 0) <= max_latency
            and (not state.resi_only or p.get("is_resi"))
            and (state.min_score == 0 or p.get("clean_score", 50) >= state.min_score)
        ]
        state.pool.sort(key=lambda x: (0 if x.get("is_resi") else 1, x.get("latency", 9999)))

    # Auto-activate if pool exists
    if state.pool and SINGBOX_PATH:
        proxy = state.get_active()
        if proxy:
            ok = start_proxy(state, proxy)
            if ok:
                state.status_msg = f"Loaded {len(state.pool)} dari pool — checking IP..."
                await check_active_ip(state)
                if state.exit_ip:
                    cc = state.exit_cc or "?"
                    state.status_msg = f"✅ Active — {flag(cc)}{state.exit_ip}  pool={len(state.pool)}/{POOL_TARGET}"

    loop = asyncio.get_event_loop()
    from concurrent.futures import ThreadPoolExecutor
    loop.set_default_executor(ThreadPoolExecutor(max_workers=max(64, workers + 30)))

    # Auto-scan immediately on launch if pool is empty
    if not state.pool:
        asyncio.ensure_future(run_scan(state, loop, re_scrape=False))

    # Start pool monitor
    monitor_task = asyncio.ensure_future(_pool_monitor(state, loop))

    print_dashboard(state)

    while True:
        try:
            cmd = await loop.run_in_executor(None, lambda: input("  > ").strip().upper())
        except (EOFError, KeyboardInterrupt):
            break

        # ── Quit ────────────────────────────────────────────────────────────
        if cmd in ("Q", "QUIT", "EXIT"):
            break

        # ── Next proxy (rotate only, no blacklist) ───────────────────────────
        elif cmd in ("N", ""):
            if not state.pool:
                state.status_msg = "⚠️ Pool kosong. Tekan R untuk scan."
            else:
                state.advance()
                proxy = state.get_active()
                if proxy:
                    state.status_msg = f"⏭ Switching [{proxy['type'].upper()}] {proxy['server']}..."
                    print_dashboard(state)
                    ok = start_proxy(state, proxy)
                    if ok:
                        state.status_msg = "Checking IP..."
                        print_dashboard(state)
                        await check_active_ip(state)
                        if state.exit_ip:
                            cc = state.exit_cc or "?"
                            state.status_msg = f"✅ Active — {flag(cc)}{state.exit_ip} ({cc})"
                        else:
                            state.status_msg = "⚠️ Proxy aktif tapi IP check gagal"
                    else:
                        state.status_msg = "❌ Gagal start sing-box untuk proxy ini"
            print_dashboard(state)

        # ── Blacklist ────────────────────────────────────────────────────────
        elif cmd == "B":
            await blacklist_current(state)
            print_dashboard(state)

        # ── Re-scan ──────────────────────────────────────────────────────────
        elif cmd in ("R", "RESCAN", "SCAN"):
            await run_scan(state, loop, re_scrape=True)

        # ── Continue scan (more) ──────────────────────────────────────────────
        elif cmd in ("M", "MORE"):
            await run_scan(state, loop, re_scrape=False)

        # ── Toggle Residential Only ──────────────────────────────────────────
        elif cmd == "RESI":
            state.resi_only = not state.resi_only
            status = "ON (Hanya Residential/ISP)" if state.resi_only else "OFF (Semua/Datacenter)"
            state.status_msg = f"🏠 Residential Filter: {status}"
            if state.resi_only and state.pool:
                state.pool = [p for p in state.pool if p.get("is_resi")]
                state.pool_idx = 0
                if not state.pool:
                    state.status_msg += " — Pool kosong, auto-scan..."
                    asyncio.ensure_future(run_scan(state, loop, re_scrape=False))
            print_dashboard(state)

        # ── Toggle Google Clean Check ────────────────────────────────────────
        elif cmd == "CLEAN":
            state.clean_check = not state.clean_check
            status = "ON (Lolos Google 204)" if state.clean_check else "OFF"
            state.status_msg = f"🛡️ Cleanliness Check: {status}"
            print_dashboard(state)

        # ── Toggle UDP Check ─────────────────────────────────────────────────
        elif cmd == "UDP":
            state.udp_check = not state.udp_check
            status = "ON (Hanya lolos UDP)" if state.udp_check else "OFF"
            state.status_msg = f"🎮 UDP Filter: {status}"
            print_dashboard(state)

        # ── Region filter (live, update target & pool) ────────────────────────
        elif cmd in ("HK", "ID", "SG", "MY", "JP", "US", "DE", "ALL", "ASIA"):
            if cmd == "ALL":
                state.regions = ["ALL"]
            elif cmd == "ASIA":
                state.regions = ["HK", "SG", "JP", "ID"]
            else:
                state.regions = [cmd]

            pool_src = state.pool
            if cmd == "ALL":
                state.status_msg = f"Region diubah ke ALL ({len(pool_src)} proxies di pool)"
            elif cmd == "ASIA":
                asia_cc = {"HK", "SG", "JP", "ID", "MY", "TW", "KR"}
                filtered = [p for p in pool_src if p.get("country", "").upper() in asia_cc]
                if filtered:
                    state.pool = filtered
                    state.pool_idx = 0
                    state.status_msg = f"Filtered 🌏ASIA: {len(filtered)} proxies"
                    proxy = state.get_active()
                    if proxy:
                        ok = start_proxy(state, proxy)
                        if ok:
                            await check_active_ip(state)
                else:
                    state.status_msg = f"Region diubah ke 🌏ASIA. (Belum ada di pool, tekan R untuk scan)"
            else:
                filtered = [p for p in pool_src if p.get("country", "").upper() == cmd]
                if filtered:
                    state.pool = filtered
                    state.pool_idx = 0
                    state.status_msg = f"Filtered {flag(cmd)}{cmd}: {len(filtered)} proxies"
                    proxy = state.get_active()
                    if proxy:
                        ok = start_proxy(state, proxy)
                        if ok:
                            await check_active_ip(state)
                            if state.exit_ip:
                                state.status_msg += f"  exit={flag(state.exit_cc or '?')}{state.exit_ip}"
                else:
                    state.status_msg = f"Region diubah ke {flag(cmd)}{cmd}. (Belum ada di pool, tekan R untuk scan)"
            print_dashboard(state)

        # ── Change max latency threshold ────────────────────────────────────
        elif cmd.startswith("L ") or cmd.startswith("LAT "):
            try:
                val = int(cmd.split()[1])
                state.max_latency = val
                state.status_msg = f"⚡ Max ping diubah ke <{val}ms"
            except Exception:
                state.status_msg = "Format salah. Contoh: L 1000 atau L 1500"
            print_dashboard(state)

        # ── Clear pool ───────────────────────────────────────────────────────
        elif cmd == "CL":
            state.pool = []
            state.pool_idx = 0
            state.active_proxy = None
            if state.active_sb:
                state.active_sb.stop()
                state.active_sb = None
            state.exit_ip = None
            save_pool([])
            state.status_msg = "Pool cleared."
            print_dashboard(state)

        # ── Clear blacklist ───────────────────────────────────────────────────
        elif cmd in ("CLB", "CLBL"):
            state.blacklist_keys = set()
            state.blacklist_ips = set()
            save_blacklist(set(), set())
            state.status_msg = "Blacklist cleared."
            print_dashboard(state)

        # ── Toggle Browser Mode (Aegis / Anti-Detect) ────────────────────────
        elif cmd in ("BR", "BROWSER"):
            state.browser_mode = not state.browser_mode
            if state.browser_mode:
                state.clean_check = True
                state.udp_check = False
                state.status_msg = "🌐 Browser Mode: AKTIF (Aegis Clean ON, UDP OFF)"
            else:
                state.status_msg = "🌐 Browser Mode: NONAKTIF"
            print_dashboard(state)

        # ── Toggle CleanIP Min Score (>= 50) ─────────────────────────────────
        elif cmd in ("SC", "SCORE"):
            state.min_score = 50 if state.min_score == 0 else 0
            status = "ON (CleanIP Score ≥ 50, Tolak Grade F/D)" if state.min_score > 0 else "OFF (Semua Score)"
            state.status_msg = f"🛡️ CleanIP Filter: {status}"
            if state.min_score > 0 and state.pool:
                state.pool = [p for p in state.pool if p.get("clean_score", 50) >= state.min_score]
                state.pool_idx = 0
                if not state.pool:
                    state.status_msg += " — Pool kosong, auto-scan..."
                    asyncio.ensure_future(run_scan(state, loop, re_scrape=False))
            print_dashboard(state)

        elif cmd.startswith("SC ") or cmd.startswith("SCORE "):
            try:
                val = int(cmd.split()[1])
                state.min_score = val
                state.status_msg = f"🛡️ CleanIP Min Score diubah ke ≥{val}"
                if state.pool:
                    state.pool = [p for p in state.pool if p.get("clean_score", 50) >= val]
                    state.pool_idx = 0
            except Exception:
                state.status_msg = "Format salah. Contoh: SC 50 atau SC 70"
            print_dashboard(state)

        # ── IP recheck ───────────────────────────────────────────────────────
        elif cmd == "IP":
            if state.active_sb and state.active_sb.is_running():
                state.status_msg = "Checking IP..."
                print_dashboard(state)
                await check_active_ip(state)
                if state.exit_ip:
                    cc = state.exit_cc or "?"
                    state.status_msg = f"Exit IP: {flag(cc)}{state.exit_ip} ({cc})"
                else:
                    state.status_msg = "IP check gagal"
            else:
                state.status_msg = "⚠️ Tidak ada proxy aktif."
            print_dashboard(state)

        else:
            state.status_msg = f"❓ {cmd}  (N/B/R/M/RESI/CLEAN/UDP/SC/BR/HK/ID/IP/CL/CLB/Q)"
            print_dashboard(state)

    # Cleanup
    monitor_task.cancel()
    if state.active_sb:
        state.active_sb.stop()
    print("\n  👋 Goodbye!\n")


def main():
    parser = argparse.ArgumentParser(description="vless2socks — V2Ray/VLESS/VMess → SOCKS5")
    parser.add_argument("--region", type=str, default=None,
                        help="Region: ID, HK, ALL (default: menu interaktif)")
    parser.add_argument("--browser", "--anti-detect", action="store_true", default=False,
                        help="Mode khusus Aegis Browser / Anti-Detect (Clean check ON, Score >= 50, UDP OFF, port 1080)")
    parser.add_argument("--min-score", "--score", type=int, default=None,
                        help="Minimal CleanIP Purity Score (0-100, default: 50 jika browser, 0 jika normal)")
    parser.add_argument("--port", type=int, default=None,
                        help="Port listener SOCKS5 (default: 1080 jika browser, 1069 jika normal)")
    parser.add_argument("--max-latency", type=int, default=DEFAULT_MAX_LATENCY,
                        help="Max latency threshold in ms (default: 1000)")
    parser.add_argument("--resi", "--resi-only", action="store_true", default=False,
                        help="Hanya simpan IP residential/consumer ISP (tolak hosting/datacenter)")
    parser.add_argument("--clean", action="store_true", default=False,
                        help="Filter IP bersih (uji Google 204 cleanliness)")
    parser.add_argument("--udp", action="store_true", default=False,
                        help="Hanya simpan node yang lolos SOCKS5 UDP check")
    parser.add_argument("--workers", "--concurrency", type=int, default=15,
                        help="Jumlah worker concurrent testing (default: 15)")
    args = parser.parse_args()

    # Browser preset logic
    if args.browser:
        args.clean = True
        args.udp = False
        if args.min_score is None:
            args.min_score = 50
        if args.port is None:
            args.port = 1080
    else:
        if args.min_score is None:
            args.min_score = 0
        if args.port is None:
            args.port = 1069

    regions = []
    if args.region:
        region = args.region.upper()
        if region == "ALL":
            regions = ["ALL"]
        elif region == "ASIA":
            regions = ["HK", "SG", "JP", "ID"]
        else:
            regions = [r.strip() for r in region.split(",")]
    else:
        print("\n" + "=" * 55)
        print("  🌐 vless2socks — V2Ray/VLESS/VMess → SOCKS5")
        print("=" * 55)
        print("  Pilih region exit IP:")
        print("  [1] 🇭🇰 Hong Kong (HK)  — Prioritas Asia ✅")
        print("  [2] 🇸🇬 Singapore (SG)  — Prioritas Asia ✅")
        print("  [3] 🇯🇵 Japan (JP)      — Prioritas Asia ✅")
        print("  [4] 🇭🇰🇸🇬 HK + SG       — Asia Tercepat 🚀")
        print("  [5] 🌏 Asia Combo (HK, SG, JP, ID) — Paling Melimpah 🔥")
        print("  [6] 🇮🇩 Indonesia (ID)  — Langka di free nodes")
        print("  [7] 🌐 Semua negara    — Terbanyak")
        print("  [8] 🛡️  Aegis Browser Mode (Asia + CleanIP Score ≥ 50) ⭐")
        print("=" * 55)
        choice = input("  Pilihan [1-8]: ").strip()
        if choice == "8":
            args.browser = True
            args.clean = True
            args.udp = False
            args.min_score = 50
            region = "HK,SG,JP,ID"
        else:
            region_map = {
                "1": "HK",
                "2": "SG",
                "3": "JP",
                "4": "HK,SG",
                "5": "HK,SG,JP,ID",
                "6": "ID",
                "7": "ALL",
            }
            region = region_map.get(choice, "HK")
        regions = ["ALL"] if region == "ALL" else [r.strip() for r in region.split(",")]

    region_str = "+".join(regions)
    resi_tag = " [🏠RESI-ONLY]" if args.resi else ""
    clean_tag = " [🛡️CLEAN]" if args.clean else ""
    udp_tag = " [🎮UDP]" if args.udp else " [🌐TCP-Web]"
    br_tag = " [🌐AEGIS-BROWSER]" if args.browser else ""
    score_tag = f" [🛡️SCORE≥{args.min_score}]" if args.min_score > 0 else ""
    print(f"\n  Region: {region_str}{resi_tag}{clean_tag}{udp_tag}{br_tag}{score_tag}  |  Port: {args.port}  |  Workers: {args.workers}  |  Max Ping: <{args.max_latency}ms")
    asyncio.run(main_async(
        regions,
        max_latency=args.max_latency,
        resi_only=args.resi,
        clean_check=args.clean,
        udp_check=args.udp,
        workers=args.workers,
        port=args.port,
        browser_mode=args.browser,
        min_score=args.min_score,
    ))


if __name__ == "__main__":
    main()
