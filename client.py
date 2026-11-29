"""
client.py - Lightweight Laptop Client for vless2socks Cloud Worker Fleet.
Connects to one or more Railway Cloud Workers, aggregates verified clean proxies,
and manages a local sing-box instance on 127.0.0.1:1080 for Aegis Browser.
Zero CPU / RAM footprint on laptop.
"""
import os
import sys
import json
import time
import asyncio
import argparse
from typing import List, Dict, Any, Optional, Set, Tuple
import aiohttp

# Core singbox helpers
from singbox import (
    find_singbox,
    build_singbox_config,
    SingBoxProcess,
    check_ip_via_socks,
    check_liveness_socks,
    kill_port,
)
from tester import _proxy_key

WORKERS_FILE = os.path.join(os.path.dirname(__file__), "workers.txt")
BLACKLIST_FILE = os.path.join(os.path.dirname(__file__), "blacklist.json")
DEFAULT_SOCKS_PORT = 1080


# ── Blacklist Management ─────────────────────────────────────────────────────
def load_blacklist() -> Tuple[Set[str], Set[str]]:
    keys = set()
    ips = set()
    if os.path.isfile(BLACKLIST_FILE):
        try:
            with open(BLACKLIST_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
                keys = set(d.get("keys", []))
                ips = set(d.get("ips", []))
        except Exception:
            pass
    return keys, ips


def save_blacklist(keys: Set[str], ips: Set[str]):
    try:
        with open(BLACKLIST_FILE, "w", encoding="utf-8") as f:
            json.dump({"keys": sorted(keys), "ips": sorted(ips)}, f, indent=2)
    except Exception:
        pass


# ── Load Worker URLs ─────────────────────────────────────────────────────────
def load_worker_urls(cli_urls: Optional[str] = None) -> List[str]:
    urls = []
    if cli_urls:
        for u in cli_urls.split(","):
            u = u.strip()
            if u:
                if not u.startswith("http"):
                    u = f"https://{u}"
                urls.append(u.rstrip("/"))
        return urls

    env_urls = os.environ.get("WORKER_URLS", "").strip()
    if env_urls:
        for u in env_urls.split(","):
            u = u.strip()
            if u:
                if not u.startswith("http"):
                    u = f"https://{u}"
                urls.append(u.rstrip("/"))
        return urls

    if os.path.isfile(WORKERS_FILE):
        try:
            with open(WORKERS_FILE, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        if not line.startswith("http"):
                            line = f"https://{line}"
                        urls.append(line.rstrip("/"))
        except Exception:
            pass

    return urls


# ── Worker Fetcher ───────────────────────────────────────────────────────────
async def fetch_pool_from_worker(
    session: aiohttp.ClientSession,
    worker_url: str,
    country: str = "ALL",
    min_score: int = 50,
    resi_only: bool = False,
) -> Tuple[str, List[Dict[str, Any]], str]:
    """Fetches /pool from a single Railway worker. Returns (worker_url, proxies, status_msg)."""
    target_url = f"{worker_url}/pool"
    params = {}
    if country and country != "ALL":
        params["country"] = country
    if min_score > 0:
        params["min_score"] = str(min_score)
    if resi_only:
        params["resi"] = "1"

    try:
        async with session.get(target_url, params=params, timeout=aiohttp.ClientTimeout(total=8)) as resp:
            if resp.status == 200:
                data = await resp.json()
                proxies = data.get("proxies", [])
                wid = data.get("worker_id", "?")
                tot = data.get("total_workers", "?")
                return (worker_url, proxies, f"Worker #{wid}/{tot}: {len(proxies)} online")
            else:
                return (worker_url, [], f"HTTP {resp.status}")
    except Exception as e:
        return (worker_url, [], f"Offline ({type(e).__name__})")


# ── Client State ─────────────────────────────────────────────────────────────
class ClientApp:
    def __init__(
        self,
        worker_urls: List[str],
        port: int = DEFAULT_SOCKS_PORT,
        min_score: int = 50,
        country: str = "ALL",
        resi_only: bool = False,
        auto_failover: bool = True,
    ):
        self.worker_urls = worker_urls
        self.port = port
        self.min_score = min_score
        self.country = country.upper()
        self.resi_only = resi_only
        self.auto_failover = auto_failover
        self.consecutive_fails = 0
        self.pool: List[Dict[str, Any]] = []
        self.pool_idx = 0
        self.active_sb: Optional[SingBoxProcess] = None
        self.active_proxy: Optional[Dict[str, Any]] = None
        self.bl_keys, self.bl_ips = load_blacklist()
        self.worker_statuses: Dict[str, str] = {}
        self.running = True
        self.singbox_path = find_singbox()
        if not self.singbox_path:
            print("\n❌ CRITICAL: sing-box binary not found! Please check singbox.py paths.\n")
            sys.exit(1)

    async def refresh_pool(self):
        """Fetches from all configured Railway workers in parallel and merges."""
        if not self.worker_urls:
            print("\n⚠️ No Railway Worker URLs configured! Add URLs to workers.txt or use --workers.\n")
            return

        async with aiohttp.ClientSession() as session:
            tasks = [
                fetch_pool_from_worker(session, url, self.country, self.min_score, self.resi_only)
                for url in self.worker_urls
            ]
            results = await asyncio.gather(*tasks)

        merged = {}
        self.worker_statuses.clear()
        for url, proxies, status_msg in results:
            self.worker_statuses[url] = status_msg
            for p in proxies:
                k = _proxy_key(p)
                ip = p.get("exit_ip", "")
                if k not in self.bl_keys and (not ip or ip not in self.bl_ips):
                    merged[k] = p

        # Sort by CleanIP score desc, latency asc
        sorted_pool = list(merged.values())
        sorted_pool.sort(key=lambda x: (-x.get("clean_score", 0), x.get("latency", 9999)))
        self.pool = sorted_pool
        self.pool_idx = 0

        # If pool is empty, attempt to trigger /scan on workers and retry
        if not self.pool and self.worker_urls:
            print("[CLIENT] Workers pool empty or refilling. Triggering scan, waiting 8s...")
            async with aiohttp.ClientSession() as s:
                for u in self.worker_urls:
                    try:
                        await s.post(f"{u}/scan", timeout=aiohttp.ClientTimeout(total=3))
                    except Exception:
                        pass
            await asyncio.sleep(8)
            async with aiohttp.ClientSession() as session:
                tasks = [
                    fetch_pool_from_worker(session, url, self.country, self.min_score, self.resi_only)
                    for url in self.worker_urls
                ]
                results = await asyncio.gather(*tasks)
            for url, proxies, status_msg in results:
                self.worker_statuses[url] = status_msg
                for p in proxies:
                    k = _proxy_key(p)
                    ip = p.get("exit_ip", "")
                    if k not in self.bl_keys and (not ip or ip not in self.bl_ips):
                        merged[k] = p
            sorted_pool = list(merged.values())
            sorted_pool.sort(key=lambda x: (-x.get("clean_score", 0), x.get("latency", 9999)))
            self.pool = sorted_pool
            self.pool_idx = 0

    def start_active_proxy(self) -> bool:
        """Starts local sing-box with the current active proxy."""
        if not self.pool:
            return False

        if self.pool_idx >= len(self.pool):
            self.pool_idx = 0

        proxy = self.pool[self.pool_idx]
        if self.active_sb:
            self.active_sb.stop()
            self.active_sb = None
            time.sleep(0.12)

        kill_port(self.port)
        time.sleep(0.05)
        config = build_singbox_config(proxy, socks_port=self.port)
        if not config:
            return False

        sb = SingBoxProcess(self.singbox_path)
        if sb.start(config, self.port):
            self.active_sb = sb
            self.active_proxy = proxy
            return True
        return False

    def next_proxy(self):
        """Advances to next proxy in pool and connects."""
        if not self.pool:
            self.render_dashboard(alert="⚠️ Pool kosong! Tekan 'R' untuk reload dari Railway.")
            return

        if len(self.pool) <= 1:
            self.render_dashboard(alert=f"⚠️ Hanya ada 1 proxy di dalam pool! IP: {self.pool[0].get('exit_ip')}. Tekan 'R' untuk refresh.")
            return

        self.pool_idx = (self.pool_idx + 1) % len(self.pool)
        self.start_active_proxy()
        new_p = self.active_proxy or {}
        new_ip = new_p.get("exit_ip", "Detecting...")
        cc = new_p.get("country", "")
        self.render_dashboard(alert=f"➡️ Berpindah ke Proxy #{self.pool_idx + 1}/{len(self.pool)}: {new_ip} ({cc})")

    def blacklist_current(self):
        """Blacklists the active proxy and switches immediately to the next."""
        old_ip = "Unknown"
        if self.active_proxy:
            old_ip = self.active_proxy.get("exit_ip", "Unknown")
            k = _proxy_key(self.active_proxy)
            self.bl_keys.add(k)
            if old_ip and old_ip != "Unknown":
                self.bl_ips.add(old_ip)
            save_blacklist(self.bl_keys, self.bl_ips)

        if self.pool and self.pool_idx < len(self.pool):
            self.pool.pop(self.pool_idx)
            if self.pool_idx >= len(self.pool):
                self.pool_idx = 0

        if not self.pool:
            self.render_dashboard(alert=f"🚫 {old_ip} diblacklist! Semua proxy habis. Tekan 'R' untuk ambil yang baru.")
            return

        self.start_active_proxy()
        new_p = self.active_proxy or {}
        new_ip = new_p.get("exit_ip", "Detecting...")
        cc = new_p.get("country", "")
        self.render_dashboard(alert=f"🚫 {old_ip} diblacklist permanen! Berganti ke #{self.pool_idx + 1}/{len(self.pool)}: {new_ip} ({cc})")

    def render_dashboard(self, alert: str = ""):
        """Renders clear, aesthetic terminal UI for Aegis Browser."""
        os.system("cls" if os.name == "nt" else "clear")
        p = self.active_proxy or {}
        ip = p.get("exit_ip", "Detecting...")
        cc = p.get("country", "??")
        city = p.get("city", "Unknown")
        tz = p.get("timezone", "Unknown")
        isp = p.get("isp", "Unknown")
        score = p.get("clean_score", 0)
        grade = p.get("clean_grade", "?")
        risk = p.get("risk_est", f"Grade {grade} ({score}/100)")
        lat = p.get("latency", 0)
        ptype = (p.get("type") or "vless").upper()
        sec = (p.get("security") or "tcp").upper()

        flag_map = {
            "HK": "🇭🇰 Hong Kong", "SG": "🇸🇬 Singapore", "JP": "🇯🇵 Japan",
            "ID": "🇮🇩 Indonesia", "US": "🇺🇸 United States", "TW": "🇹🇼 Taiwan",
            "KR": "🇰🇷 South Korea", "MY": "🇲🇾 Malaysia", "TH": "🇹🇭 Thailand",
        }
        loc_str = flag_map.get(cc, f"🌐 {cc} - {city}")

        print("=" * 70)
        print("   🚀 vless2socks Client for Aegis Browser (Cloud Worker Fleet)")
        print(f"   SOCKS5 Proxy Listener : 127.0.0.1:{self.port} (Browser Ready)")
        print("=" * 70)

        if alert:
            print(f"  🔔 {alert}\n" + "-" * 70)

        print(f"  📍 Location / Region  : {loc_str}")
        print(f"  🌐 Exit IP Address    : {ip}")
        print(f"  🕒 Timezone           : {tz} (Set Aegis Profile to this)")
        print(f"  🛡️ CleanIP.io Score   : {score}/100 -> {risk}")
        print(f"  🏢 ISP / ASN          : {isp}")
        print(f"  ⚡ Latency            : {lat} ms  |  Protocol: {ptype} ({sec})")
        resi_count = sum(1 for x in self.pool if x.get("is_resi"))
        dc_count = len(self.pool) - resi_count
        mode_tag = "🏠 RESIDENTIAL ONLY (Grade A)" if self.resi_only else "🌐 SEMUA (Resi + Biasa)"
        failover_str = "🟢 Aktif (3x toleransi)" if self.auto_failover else "🔴 Nonaktif (IP Terkunci)"
        bl_tag = f"{len(self.bl_ips)} IP" if self.bl_ips else "0 (Bersih)"
        print(f"  📊 Pool Total         : {len(self.pool)} Proxies  |  Posisi: [{self.pool_idx + 1}/{len(self.pool)}]")
        print(f"  📦 Rincian Pool       : 🏠 Residential: {resi_count}  |  🏢 IP Biasa (DC): {dc_count}  |  🚫 Blacklist: {bl_tag}")
        print(f"  🎯 Mode Aktif         : {mode_tag}  |  Filter: {self.country}")
        print(f"  🔄 Auto-Failover      : {failover_str}")
        print("-" * 70)

        print("  ☁️ Cloud Worker Fleet Status:")
        for w_url, w_stat in self.worker_statuses.items():
            short_url = w_url.replace("https://", "").replace("http://", "").split("/")[0]
            print(f"     • {short_url:<35} : {w_stat}")
        print("-" * 70)

        print("  ⌨️ Commands: [N] Next Proxy  |  [B] Blacklist & Next  |  [R] Reload Pool")
        print("               [S] Toggle Resi Only     |  [A] Toggle Auto-Failover")
        print("               [X] Reset Blacklist      |  [C] Filter Country   |  [Q] Quit")
        print("=" * 70)
        print("Press hotkey: ", end="", flush=True)

    async def health_monitor_loop(self):
        """Background heartbeat checking if active proxy is alive. Auto-recovers if dead (3 consecutive fails)."""
        await asyncio.sleep(15)
        while self.running:
            try:
                if not self.auto_failover:
                    await asyncio.sleep(20)
                    continue

                if self.active_proxy and self.active_sb and self.active_sb.is_running():
                    alive, lat = await check_liveness_socks(self.port, timeout=5.0)
                    if alive:
                        self.consecutive_fails = 0
                    else:
                        self.consecutive_fails += 1
                        if self.consecutive_fails >= 3:
                            self.consecutive_fails = 0
                            self.next_proxy()
                            self.render_dashboard(alert="⚠️ Proxy terputus 3x berturut-turut! Otomatis dialihkan ke node cadangan.")
            except Exception:
                pass
            await asyncio.sleep(20)

    async def input_loop(self):
        """Non-blocking keyboard command handler with instant keypress on Windows."""
        loop = asyncio.get_event_loop()

        def _get_key_press():
            if os.name == "nt":
                import msvcrt
                while True:
                    ch = msvcrt.getwch()
                    if ch in ("\r", "\n"):
                        return "N"  # Enter key advances to Next proxy
                    if ch in ("\x03", "\x1a"):  # Ctrl+C or Ctrl+Z
                        return "Q"
                    if ch.strip():
                        return ch.strip().upper()
            else:
                line = sys.stdin.readline()
                return line.strip().upper()

        while self.running:
            cmd = await loop.run_in_executor(None, _get_key_press)
            if cmd in ("N", ""):
                self.next_proxy()
            elif cmd == "B":
                self.blacklist_current()
            elif cmd == "S":
                self.resi_only = not self.resi_only
                mode_name = "🏠 Residential Only (Grade A)" if self.resi_only else "🌐 All Clean Nodes (Score >= 50)"
                print(f"\n[INFO] Switching mode to: {mode_name}...")
                await self.refresh_pool()
                self.start_active_proxy()
                self.render_dashboard(alert=f"Mode switched to: {mode_name}")
            elif cmd == "A":
                self.auto_failover = not self.auto_failover
                self.consecutive_fails = 0
                stat = "🟢 AKTIF (3x toleransi)" if self.auto_failover else "🔴 NONAKTIF (IP Terkunci Statis)"
                self.render_dashboard(alert=f"Auto-Failover diubah ke: {stat}")
            elif cmd == "X":
                self.bl_keys.clear()
                self.bl_ips.clear()
                save_blacklist(self.bl_keys, self.bl_ips)
                print("\n[INFO] Blacklist dibersihkan! Mengambil ulang semua proxy dari Railway...")
                await self.refresh_pool()
                self.start_active_proxy()
                self.render_dashboard(alert=f"Blacklist berhasil direset! Total pool sekarang: {len(self.pool)} proxies.")
            elif cmd == "R":
                print("\n[INFO] Refreshing proxy pool from Railway workers...")
                await self.refresh_pool()
                self.start_active_proxy()
                self.render_dashboard(alert=f"Pool refreshed from Railway! Total: {len(self.pool)} clean proxies.")
            elif cmd == "C":
                print("\nEnter Country Filter (HK, SG, JP, ID, US, ALL): ", end="", flush=True)
                new_c = (await loop.run_in_executor(None, sys.stdin.readline)).strip().upper()
                if new_c:
                    self.country = new_c
                    await self.refresh_pool()
                    self.start_active_proxy()
                    self.render_dashboard(alert=f"Country filter changed to {self.country}!")
            elif cmd == "Q":
                self.running = False
                break

    async def run(self):
        print(f"\n[CLIENT] Connecting to Railway Cloud Workers...")
        await self.refresh_pool()

        if not self.pool:
            print("\n❌ Could not find any clean proxies from workers matching criteria.")
            print("Make sure your Railway workers are deployed and finished scanning.")
            print("Check your worker URL in workers.txt or open the worker URL in your browser.\n")
            return

        if not self.start_active_proxy():
            print("\n❌ Failed to start sing-box proxy listener on port", self.port)
            return

        self.render_dashboard()

        # Run background tasks
        monitor_task = asyncio.create_task(self.health_monitor_loop())
        input_task = asyncio.create_task(self.input_loop())

        await input_task
        monitor_task.cancel()
        if self.active_sb:
            self.active_sb.stop()
        print("\n[CLIENT] vless2socks client stopped. Sing-box closed.\n")


# ── CLI Entrypoint ───────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="vless2socks Laptop Client for Aegis Browser")
    parser.add_argument("--workers", help="Comma-separated Railway Worker URLs")
    parser.add_argument("--port", type=int, default=DEFAULT_SOCKS_PORT, help="Local SOCKS5 port (default: 1080)")
    parser.add_argument("--country", default="ALL", help="Target country filter (HK, SG, JP, ID, or ALL)")
    parser.add_argument("--min-score", type=int, default=50, help="CleanIP minimum purity score (default: 50)")
    parser.add_argument("--resi", action="store_true", help="Filter Residential / Mobile IPs only (CleanIP Grade A)")
    parser.add_argument("--no-auto-failover", action="store_true", help="Disable automatic proxy rotation when dead (keep IP strictly locked)")
    args = parser.parse_args()

    worker_urls = load_worker_urls(args.workers)
    if not worker_urls:
        print("\n" + "=" * 65)
        print("   ⚠️  No Railway Cloud Worker URLs found!")
        print("=" * 65)
        print("Please enter your Railway worker URL(s):")
        print("(If you have multiple workers, separate with comma)")
        print("Example: https://worker1.up.railway.app,https://worker2.up.railway.app\n")
        try:
            inp = input("Worker URL(s): ").strip()
            if inp:
                worker_urls = load_worker_urls(inp)
                # Save to workers.txt for future runs
                with open(WORKERS_FILE, "w", encoding="utf-8") as f:
                    f.write("# Railway Cloud Worker URLs (one per line)\n")
                    for u in worker_urls:
                        f.write(f"{u}\n")
                print(f"[OK] Saved to {WORKERS_FILE}\n")
        except (KeyboardInterrupt, EOFError):
            sys.exit(0)

    app = ClientApp(
        worker_urls,
        port=args.port,
        min_score=args.min_score,
        country=args.country,
        resi_only=args.resi,
        auto_failover=not args.no_auto_failover,
    )
    asyncio.run(app.run())


if __name__ == "__main__":
    main()
