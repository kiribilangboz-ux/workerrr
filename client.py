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
import sqlite3
import urllib.request
import asyncio
import argparse
from typing import List, Dict, Any, Optional, Set, Tuple
import aiohttp

# Core singbox helpers
from singbox import (
    find_singbox,
    build_singbox_config,
    build_multi_singbox_config,
    SingBoxProcess,
    check_ip_via_socks,
    check_liveness_socks,
    kill_port,
)
from tester import _proxy_key

WORKERS_FILE = os.path.join(os.path.dirname(__file__), "workers.txt")
BLACKLIST_FILE = os.path.join(os.path.dirname(__file__), "blacklist.json")
AEGIS_DB_CANDIDATES = [
    r"D:\aegis-browser\src\storage\aegis.db",
    r"D:\aegis-browser\storage\aegis.db",
]
DEFAULT_AEGIS_API = "http://127.0.0.1:50325"
DEFAULT_SOCKS_PORT = 1080


def find_aegis_db(custom_path: Optional[str] = None) -> Optional[str]:
    """Locate Aegis Browser SQLite DB for used_ips synchronization."""
    candidates = []
    if custom_path:
        candidates.append(custom_path)
    env_db = os.environ.get("AEGIS_DB_PATH", "").strip()
    if env_db:
        candidates.append(env_db)
    candidates.extend(AEGIS_DB_CANDIDATES)
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return None


def load_aegis_used_ips(db_path: Optional[str] = None, api_url: str = DEFAULT_AEGIS_API) -> Set[str]:
    """Load previously used exit IPs from Aegis Browser SQLite DB and optional local API."""
    used: Set[str] = set()
    resolved_db = find_aegis_db(db_path)
    if resolved_db:
        try:
            conn = sqlite3.connect(f"file:{resolved_db}?mode=ro", uri=True, timeout=2.0)
            cur = conn.execute("SELECT ip FROM used_ips")
            for row in cur.fetchall():
                if row and row[0]:
                    used.add(str(row[0]).strip())
            conn.close()
        except Exception:
            try:
                conn = sqlite3.connect(resolved_db, timeout=2.0)
                cur = conn.execute("SELECT ip FROM used_ips")
                for row in cur.fetchall():
                    if row and row[0]:
                        used.add(str(row[0]).strip())
                conn.close()
            except Exception:
                pass

    # Merge from running Aegis API in case DB WAL/cache is newer
    if api_url:
        try:
            req = urllib.request.Request(f"{api_url.rstrip('/')}/api/v1/proxy/used-ips")
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    for item in data.get("data", {}).get("list", []):
                        ip = str(item.get("ip", "")).strip()
                        if ip:
                            used.add(ip)
        except Exception:
            pass
    return used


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
        slots: int = 1,
        min_score: int = 50,
        country: str = "ALL",
        resi_only: bool = False,
        auto_failover: bool = True,
        filter_aegis_used: bool = True,
        aegis_db_path: Optional[str] = None,
        wait_timeout: int = 180,
    ):
        self.worker_urls = worker_urls
        self.port = port
        self.slots = max(1, min(int(slots), 20))
        self.slot_ports: List[int] = [self.port + i for i in range(self.slots)]
        self.min_score = min_score
        self.country = country.upper()
        self.resi_only = resi_only
        self.auto_failover = auto_failover
        self.filter_aegis_used = filter_aegis_used
        self.wait_timeout = max(0, int(wait_timeout))
        self.aegis_db_path = find_aegis_db(aegis_db_path)
        self.aegis_used_ips: Set[str] = load_aegis_used_ips(self.aegis_db_path)
        self.aegis_skipped_count = 0
        self.consecutive_fails = 0
        self.slot_fails: List[int] = [0] * self.slots
        self.pool: List[Dict[str, Any]] = []
        self.pool_idx = 0
        self.slot_proxies: List[Optional[Dict[str, Any]]] = [None] * self.slots
        self.slot_cursors: List[int] = [0] * self.slots
        self.active_sb: Optional[SingBoxProcess] = None
        self.active_proxy: Optional[Dict[str, Any]] = None
        self.bl_keys, self.bl_ips = load_blacklist()
        self.worker_statuses: Dict[str, str] = {}
        self.running = True
        self.singbox_path = find_singbox()
        if not self.singbox_path:
            print("\n❌ CRITICAL: sing-box binary not found! Please check singbox.py paths.\n")
            sys.exit(1)

    def _reload_aegis_used_ips(self):
        self.aegis_used_ips = load_aegis_used_ips(self.aegis_db_path)

    def _is_blocked_proxy(self, p: Dict[str, Any]) -> bool:
        k = _proxy_key(p)
        ip = str(p.get("exit_ip", "")).strip()
        if k in self.bl_keys:
            return True
        if ip and ip in self.bl_ips:
            return True
        if self.filter_aegis_used and ip and ip in self.aegis_used_ips:
            return True
        return False

    def _other_slot_ips(self, exclude_slot: int) -> Set[str]:
        used = set()
        for idx, sp in enumerate(self.slot_proxies):
            if idx != exclude_slot and sp:
                ip = str(sp.get("exit_ip", "")).strip()
                if ip:
                    used.add(ip)
        return used

    def _assign_next_for_slot(self, slot_idx: int, start_cursor: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """Pick next clean proxy for slot_idx whose exit_ip is not used by other slots or Aegis DB."""
        if not self.pool:
            self.slot_proxies[slot_idx] = None
            return None

        other_ips = self._other_slot_ips(slot_idx)
        current_key = _proxy_key(self.slot_proxies[slot_idx]) if self.slot_proxies[slot_idx] else None
        total = len(self.pool)
        base = (self.slot_cursors[slot_idx] if start_cursor is None else start_cursor) % total

        # First pass: avoid other slots' IPs and avoid picking exact same node
        for step in range(total):
            idx = (base + step) % total
            cand = self.pool[idx]
            ip = str(cand.get("exit_ip", "")).strip()
            if self._is_blocked_proxy(cand):
                continue
            if ip and ip in other_ips:
                continue
            if current_key and _proxy_key(cand) == current_key and total > 1:
                continue
            self.slot_proxies[slot_idx] = cand
            self.slot_cursors[slot_idx] = (idx + 1) % total
            if slot_idx == 0:
                self.pool_idx = idx
                self.active_proxy = cand
            return cand

        # Second pass: allow wrapping back to current node if it's the only distinct IP available
        for step in range(total):
            idx = (base + step) % total
            cand = self.pool[idx]
            ip = str(cand.get("exit_ip", "")).strip()
            if self._is_blocked_proxy(cand) or (ip and ip in other_ips):
                continue
            self.slot_proxies[slot_idx] = cand
            self.slot_cursors[slot_idx] = (idx + 1) % total
            if slot_idx == 0:
                self.pool_idx = idx
                self.active_proxy = cand
            return cand

        self.slot_proxies[slot_idx] = None
        if slot_idx == 0:
            self.active_proxy = None
        return None

    def _assign_all_slots(self, preserve_existing: bool = True):
        """Ensure every active slot holds a distinct exit_ip filtered against used_ips."""
        pool_by_key = {_proxy_key(p): idx for idx, p in enumerate(self.pool)}
        assigned_ips: Set[str] = set()

        # Keep still-valid existing slot assignments when refreshing
        if preserve_existing:
            for s in range(self.slots):
                cur = self.slot_proxies[s]
                if cur:
                    k = _proxy_key(cur)
                    ip = str(cur.get("exit_ip", "")).strip()
                    if k in pool_by_key and not self._is_blocked_proxy(cur) and (not ip or ip not in assigned_ips):
                        if ip:
                            assigned_ips.add(ip)
                        self.slot_cursors[s] = (pool_by_key[k] + 1) % max(1, len(self.pool))
                    else:
                        self.slot_proxies[s] = None
        else:
            self.slot_proxies = [None] * self.slots

        for s in range(self.slots):
            if self.slot_proxies[s] is None:
                self._assign_next_for_slot(s, start_cursor=0)

        self.active_proxy = self.slot_proxies[0] if self.slot_proxies else None

    async def refresh_pool(self, wait_for_ready: bool = False):
        """Fetches from all configured Railway workers in parallel and merges.
        When wait_for_ready=True, waits up to self.wait_timeout seconds for a sleeping
        or cold-starting Railway worker to wake up and scan clean proxies.
        """
        if not self.worker_urls:
            print("\n⚠️ No Railway Worker URLs configured! Add URLs to workers.txt or use --workers.\n")
            return

        self._reload_aegis_used_ips()

        async def _pull_once(session: aiohttp.ClientSession):
            tasks = [
                fetch_pool_from_worker(session, url, self.country, self.min_score, self.resi_only)
                for url in self.worker_urls
            ]
            return await asyncio.gather(*tasks)

        def _merge_results(res_list):
            merged: Dict[str, Dict[str, Any]] = {}
            skipped_aegis = 0
            self.worker_statuses.clear()
            for url, proxies, status_msg in res_list:
                self.worker_statuses[url] = status_msg
                for p in proxies:
                    k = _proxy_key(p)
                    ip = str(p.get("exit_ip", "")).strip()
                    if k in self.bl_keys or (ip and ip in self.bl_ips):
                        continue
                    if self.filter_aegis_used and ip and ip in self.aegis_used_ips:
                        skipped_aegis += 1
                        continue
                    merged[k] = p
            return merged, skipped_aegis

        def _distinct_ip_count(items_map: Dict[str, Dict[str, Any]]) -> int:
            return len({str(p.get("exit_ip", "")).strip() for p in items_map.values() if p.get("exit_ip")})

        async def _trigger_scans(session: aiohttp.ClientSession):
            for u in self.worker_urls:
                try:
                    await session.post(f"{u}/scan", timeout=aiohttp.ClientTimeout(total=4))
                except Exception:
                    pass

        async def _fetch_worker_progress(session: aiohttp.ClientSession) -> str:
            parts = []
            for u in self.worker_urls:
                try:
                    async with session.get(f"{u}/stats", timeout=aiohttp.ClientTimeout(total=4)) as r:
                        if r.status == 200:
                            st = await r.json()
                            parts.append(
                                f"{st.get('status', '?')} "
                                f"(tested={st.get('total_tested', 0)}/{st.get('total_sharded', 0)}, "
                                f"worker_pool={st.get('active_pool_count', 0)})"
                            )
                except Exception:
                    parts.append("waking/offline")
            return " | ".join(parts)

        async with aiohttp.ClientSession() as session:
            results = await _pull_once(session)
            merged, skipped_aegis = _merge_results(results)

            if wait_for_ready and self.wait_timeout > 0 and _distinct_ip_count(merged) < self.slots:
                start_ts = time.time()
                first_found_ts: Optional[float] = start_ts if merged else None
                scan_triggered = False

                while True:
                    distinct_cnt = _distinct_ip_count(merged)
                    elapsed = int(time.time() - start_ts)
                    if distinct_cnt >= self.slots:
                        break
                    if merged and first_found_ts and (time.time() - first_found_ts) >= 15.0:
                        break
                    if elapsed >= self.wait_timeout:
                        break

                    if not scan_triggered and not merged:
                        await _trigger_scans(session)
                        scan_triggered = True

                    prog = await _fetch_worker_progress(session)
                    print(
                        f"\r[CLIENT] Menunggu Railway worker ({elapsed}s/{self.wait_timeout}s) · "
                        f"Fresh: {distinct_cnt}/{self.slots} · {prog}   ",
                        end="",
                        flush=True,
                    )
                    await asyncio.sleep(4)
                    results = await _pull_once(session)
                    merged, skipped_aegis = _merge_results(results)
                    if merged and first_found_ts is None:
                        first_found_ts = time.time()
                print()
            elif not merged and self.worker_urls:
                print("[CLIENT] Workers pool empty or refilling. Triggering scan, waiting 8s...")
                await _trigger_scans(session)
                await asyncio.sleep(8)
                results = await _pull_once(session)
                merged, skipped_aegis = _merge_results(results)

        sorted_pool = list(merged.values())
        sorted_pool.sort(key=lambda x: (-x.get("clean_score", 0), x.get("latency", 9999)))
        self.pool = sorted_pool
        self.aegis_skipped_count = skipped_aegis
        self.pool_idx = 0
        self._assign_all_slots(preserve_existing=False)

    def start_active_proxy(self) -> bool:
        """Starts local sing-box covering all configured SOCKS5 slot ports."""
        slot_pairs = [(self.slot_ports[i], self.slot_proxies[i]) for i in range(self.slots) if self.slot_proxies[i]]
        if not slot_pairs:
            return False

        if self.active_sb:
            self.active_sb.stop()
            self.active_sb = None
            time.sleep(0.12)

        for p in self.slot_ports:
            kill_port(p)
        time.sleep(0.05)

        config = (
            build_singbox_config(slot_pairs[0][1], socks_port=slot_pairs[0][0])
            if len(slot_pairs) == 1
            else build_multi_singbox_config(slot_pairs)
        )
        if not config:
            return False

        sb = SingBoxProcess(self.singbox_path)
        if sb.start(config, slot_pairs[0][0]):
            self.active_sb = sb
            self.active_proxy = self.slot_proxies[0]
            return True
        return False

    def next_proxy(self, slot_idx: Optional[int] = None):
        """Advances to next distinct fresh proxy for one slot or all slots."""
        self._reload_aegis_used_ips()
        if not self.pool:
            self.render_dashboard(alert="⚠️ Pool kosong! Tekan 'R' untuk reload dari Railway.")
            return

        if slot_idx is not None:
            cand = self._assign_next_for_slot(slot_idx)
            if not cand:
                self.render_dashboard(alert=f"⚠️ Tidak ada IP fresh tersisa untuk Slot {slot_idx + 1} (Port {self.slot_ports[slot_idx]})!")
                return
            self.slot_fails[slot_idx] = 0
            self.start_active_proxy()
            new_ip = cand.get("exit_ip", "Detecting...")
            cc = cand.get("country", "")
            self.render_dashboard(alert=f"➡️ Slot {slot_idx + 1} (:{self.slot_ports[slot_idx]}) pindah ke {new_ip} ({cc})")
            return

        # Rotate all slots together
        if self.slots == 1 and len(self.pool) <= 1:
            self.render_dashboard(alert=f"⚠️ Hanya ada 1 proxy di dalam pool! IP: {self.pool[0].get('exit_ip')}. Tekan 'R' untuk refresh.")
            return

        changed = []
        for s in range(self.slots):
            cand = self._assign_next_for_slot(s)
            self.slot_fails[s] = 0
            if cand:
                changed.append(f"#{s + 1}:{cand.get('exit_ip', '?')}")
        self.start_active_proxy()
        summary = " | ".join(changed) if changed else "Kosong"
        if self.slots == 1:
            new_p = self.active_proxy or {}
            self.render_dashboard(alert=f"➡️ Berpindah ke Proxy #{self.pool_idx + 1}/{len(self.pool)}: {new_p.get('exit_ip', '?')} ({new_p.get('country', '')})")
        else:
            self.render_dashboard(alert=f"➡️ Semua {self.slots} slot dirotasi: {summary}")

    def blacklist_current(self, slot_idx: int = 0):
        """Blacklists the proxy in slot_idx and replaces it with the next distinct fresh IP."""
        target = self.slot_proxies[slot_idx] if 0 <= slot_idx < self.slots else self.active_proxy
        old_ip = "Unknown"
        if target:
            old_ip = target.get("exit_ip", "Unknown")
            k = _proxy_key(target)
            self.bl_keys.add(k)
            if old_ip and old_ip != "Unknown":
                self.bl_ips.add(old_ip)
            save_blacklist(self.bl_keys, self.bl_ips)

        # Remove blacklisted items from in-memory pool immediately
        self.pool = [p for p in self.pool if not self._is_blocked_proxy(p)]
        if not self.pool:
            self.slot_proxies[slot_idx] = None
            if slot_idx == 0:
                self.active_proxy = None
            self.start_active_proxy()
            self.render_dashboard(alert=f"🚫 {old_ip} diblacklist! Semua proxy habis. Tekan 'R' untuk ambil yang baru.")
            return

        cand = self._assign_next_for_slot(slot_idx)
        self.slot_fails[slot_idx] = 0
        self.start_active_proxy()
        if cand:
            new_ip = cand.get("exit_ip", "Detecting...")
            cc = cand.get("country", "")
            self.render_dashboard(alert=f"🚫 {old_ip} diblacklist permanen! Slot {slot_idx + 1} (:{self.slot_ports[slot_idx]}) -> {new_ip} ({cc})")
        else:
            self.render_dashboard(alert=f"🚫 {old_ip} diblacklist! Tidak ada IP unik tersisa untuk Slot {slot_idx + 1}.")

    def render_dashboard(self, alert: str = ""):
        """Renders clear, aesthetic terminal UI for Aegis Browser."""
        os.system("cls" if os.name == "nt" else "clear")
        flag_map = {
            "HK": "🇭🇰 HK", "SG": "🇸🇬 SG", "JP": "🇯🇵 JP",
            "ID": "🇮🇩 ID", "US": "🇺🇸 US", "TW": "🇹🇼 TW",
            "KR": "🇰🇷 KR", "MY": "🇲🇾 MY", "TH": "🇹🇭 TH",
        }

        print("=" * 78)
        print("   🚀 vless2socks Client for Aegis Browser (Cloud Worker Fleet)")
        ports_str = ", ".join(f"127.0.0.1:{p}" for p in self.slot_ports)
        print(f"   SOCKS5 Listener ({self.slots} Slot) : {ports_str}")
        print("=" * 78)

        if alert:
            print(f"  🔔 {alert}\n" + "-" * 78)

        if self.slots == 1:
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
            loc_str = flag_map.get(cc, f"🌐 {cc}") + f" - {city}"

            print(f"  📍 Location / Region  : {loc_str}")
            print(f"  🌐 Exit IP Address    : {ip}")
            print(f"  🕒 Timezone           : {tz} (Set Aegis Profile to this)")
            print(f"  🛡️ CleanIP.io Score   : {score}/100 -> {risk}")
            print(f"  🏢 ISP / ASN          : {isp}")
            print(f"  ⚡ Latency            : {lat} ms  |  Protocol: {ptype} ({sec})")
        else:
            print("  🖥️ Active Multi-Browser Slots (Setiap port = 1 Exit IP unik):")
            for idx, port_num in enumerate(self.slot_ports):
                sp = self.slot_proxies[idx]
                if sp:
                    ip = sp.get("exit_ip", "?")
                    cc = sp.get("country", "??")
                    loc = flag_map.get(cc, cc)
                    sc = sp.get("clean_score", 0)
                    lat = sp.get("latency", 0)
                    tz = sp.get("timezone", "") or "-"
                    tag = "🏠" if sp.get("is_resi") else "🏢"
                    isp = (sp.get("isp") or "")[:22]
                    print(f"     [Slot {idx + 1}] 127.0.0.1:{port_num} -> {tag} {ip:<15} | {loc} | {sc}pt | {lat:>3}ms | {tz} | {isp}")
                else:
                    print(f"     [Slot {idx + 1}] 127.0.0.1:{port_num} -> ⚠️ [Kosong - IP Fresh Unik Habis]")

        resi_count = sum(1 for x in self.pool if x.get("is_resi"))
        dc_count = len(self.pool) - resi_count
        distinct_ips = len({str(x.get("exit_ip", "")).strip() for x in self.pool if x.get("exit_ip")})
        mode_tag = "🏠 RESIDENTIAL ONLY (Grade A)" if self.resi_only else "🌐 SEMUA (Resi + Biasa)"
        failover_str = "🟢 Aktif (3x toleransi)" if self.auto_failover else "🔴 Nonaktif (IP Terkunci)"
        bl_tag = f"{len(self.bl_ips)} IP" if self.bl_ips else "0 (Bersih)"
        aegis_tag = (
            f"🟢 ON ({len(self.aegis_used_ips)} used di DB, {self.aegis_skipped_count} disaring)"
            if self.filter_aegis_used
            else f"🔴 OFF ({len(self.aegis_used_ips)} di DB diabaikan)"
        )
        print("-" * 78)
        print(f"  📊 Pool Fresh         : {len(self.pool)} Proxies ({distinct_ips} Exit IP unik)")
        print(f"  📦 Rincian Pool       : 🏠 Resi: {resi_count} | 🏢 Biasa (DC): {dc_count} | 🚫 Blacklist: {bl_tag}")
        print(f"  🛡️ Filter Aegis Used  : {aegis_tag}")
        print(f"  🎯 Mode Aktif         : {mode_tag}  |  Filter: {self.country}")
        print(f"  🔄 Auto-Failover      : {failover_str}")
        print("-" * 78)

        print("  ☁️ Cloud Worker Fleet Status:")
        for w_url, w_stat in self.worker_statuses.items():
            short_url = w_url.replace("https://", "").replace("http://", "").split("/")[0]
            print(f"     • {short_url:<35} : {w_stat}")
        print("-" * 78)

        if self.slots == 1:
            print("  ⌨️ Commands: [N] Next Proxy  |  [B] Blacklist & Next  |  [R] Reload Pool")
        else:
            max_slot_key = min(self.slots, 9)
            print(f"  ⌨️ Commands: [1-{max_slot_key}] Next Slot  |  [N] Next Semua Slot  |  [B] Blacklist Slot")
        print("               [F] Toggle Aegis Filter  |  [S] Toggle Resi Only  |  [A] Auto-Failover")
        print("               [R] Reload Pool          |  [X] Reset Blacklist   |  [C] Country  |  [Q] Quit")
        print("=" * 78)
        print("Press hotkey: ", end="", flush=True)

    async def health_monitor_loop(self):
        """Background heartbeat checking each active slot independently and keeping on-demand worker awake."""
        await asyncio.sleep(15)
        tick = 0
        while self.running:
            try:
                tick += 1
                # Send lightweight client heartbeat every 4 minutes so Railway stays awake only while client runs
                if tick % 12 == 0 and self.worker_urls:
                    async with aiohttp.ClientSession() as s:
                        for u in self.worker_urls:
                            try:
                                await s.get(f"{u}/health", params={"client": "1"}, timeout=aiohttp.ClientTimeout(total=5))
                            except Exception:
                                pass

                if not self.auto_failover:
                    await asyncio.sleep(20)
                    continue

                if self.active_sb and self.active_sb.is_running():
                    for idx, port_num in enumerate(self.slot_ports):
                        if not self.slot_proxies[idx]:
                            continue
                        alive, _ = await check_liveness_socks(port_num, timeout=5.0)
                        if alive:
                            self.slot_fails[idx] = 0
                        else:
                            self.slot_fails[idx] += 1
                            if self.slot_fails[idx] >= 3:
                                self.slot_fails[idx] = 0
                                self.next_proxy(slot_idx=idx)
                                self.render_dashboard(
                                    alert=f"⚠️ Slot {idx + 1} (:{port_num}) terputus 3x! Otomatis dialihkan ke IP fresh cadangan."
                                )
                                break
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
            if cmd.isdigit() and 1 <= int(cmd) <= self.slots:
                self.next_proxy(slot_idx=int(cmd) - 1)
            elif cmd in ("N", ""):
                self.next_proxy()
            elif cmd == "B":
                if self.slots == 1:
                    self.blacklist_current(0)
                else:
                    print(f"\nPilih nomor slot yang mau diblacklist (1-{self.slots}, atau 0 batal): ", end="", flush=True)
                    choice = await loop.run_in_executor(None, _get_key_press)
                    if choice.isdigit() and 1 <= int(choice) <= self.slots:
                        self.blacklist_current(int(choice) - 1)
                    else:
                        self.render_dashboard(alert="Blacklist dibatalkan.")
            elif cmd == "F":
                self.filter_aegis_used = not self.filter_aegis_used
                st = "🟢 AKTIF" if self.filter_aegis_used else "🔴 NONAKTIF"
                print(f"\n[INFO] Filter Aegis used_ips diubah ke: {st}...")
                await self.refresh_pool()
                self.start_active_proxy()
                self.render_dashboard(alert=f"Filter Aegis used_ips: {st}")
            elif cmd == "S":
                self.resi_only = not self.resi_only
                mode_name = "🏠 Residential Only (Grade A)" if self.resi_only else "🌐 All Clean Nodes (Score >= 50)"
                print(f"\n[INFO] Switching mode to: {mode_name}...")
                await self.refresh_pool()
                self.start_active_proxy()
                self.render_dashboard(alert=f"Mode switched to: {mode_name}")
            elif cmd == "A":
                self.auto_failover = not self.auto_failover
                self.slot_fails = [0] * self.slots
                stat = "🟢 AKTIF (3x toleransi)" if self.auto_failover else "🔴 NONAKTIF (IP Terkunci Statis)"
                self.render_dashboard(alert=f"Auto-Failover diubah ke: {stat}")
            elif cmd == "X":
                self.bl_keys.clear()
                self.bl_ips.clear()
                save_blacklist(self.bl_keys, self.bl_ips)
                print("\n[INFO] Blacklist dibersihkan! Mengambil ulang semua proxy dari Railway...")
                await self.refresh_pool()
                self.start_active_proxy()
                self.render_dashboard(alert=f"Blacklist berhasil direset! Total pool fresh sekarang: {len(self.pool)} proxies.")
            elif cmd == "R":
                print("\n[INFO] Refreshing proxy pool & Aegis used_ips...")
                await self.refresh_pool()
                self.start_active_proxy()
                self.render_dashboard(alert=f"Pool refreshed! Total: {len(self.pool)} proxies ({self.aegis_skipped_count} disaring karena sudah dipakai Aegis).")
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
        print(f"\n[CLIENT] Connecting to Railway Cloud Workers (auto-wait up to {self.wait_timeout}s)...")
        await self.refresh_pool(wait_for_ready=True)

        if not self.pool:
            print("\n❌ Could not find any clean proxies from workers matching criteria.")
            for w_url, w_stat in self.worker_statuses.items():
                print(f"   • {w_url} -> {w_stat}")
            if self.aegis_skipped_count > 0:
                print(f"   • {self.aegis_skipped_count} proxies filtered out because already in Aegis used_ips ({len(self.aegis_used_ips)} IPs).")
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
    parser.add_argument("--port", type=int, default=DEFAULT_SOCKS_PORT, help="Starting local SOCKS5 port (default: 1080)")
    parser.add_argument("--slots", type=int, default=1, help="Number of simultaneous proxy slots/ports (e.g. 3 for 1081..1083)")
    parser.add_argument("--country", default="ALL", help="Target country filter (HK, SG, JP, ID, or ALL)")
    parser.add_argument("--min-score", type=int, default=50, help="CleanIP minimum purity score (default: 50)")
    parser.add_argument("--resi", action="store_true", help="Filter Residential / Mobile IPs only (CleanIP Grade A)")
    parser.add_argument("--no-auto-failover", action="store_true", help="Disable automatic proxy rotation when dead (keep IP strictly locked)")
    parser.add_argument("--no-aegis-filter", action="store_true", help="Do not filter out IPs recorded in Aegis used_ips")
    parser.add_argument("--aegis-db", help="Optional custom path to Aegis Browser aegis.db")
    parser.add_argument("--wait-timeout", type=int, default=180, help="Seconds to wait for sleeping Railway worker on startup (default: 180)")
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
        slots=args.slots,
        min_score=args.min_score,
        country=args.country,
        resi_only=args.resi,
        auto_failover=not args.no_auto_failover,
        filter_aegis_used=not args.no_aegis_filter,
        aegis_db_path=args.aegis_db,
        wait_timeout=args.wait_timeout,
    )
    asyncio.run(app.run())


if __name__ == "__main__":
    main()
