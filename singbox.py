"""
singbox.py - Generate sing-box configs and manage sing-box process.
Converts parsed V2Ray/VLESS/VMess/Trojan proxy dicts to sing-box JSON configs.
"""
import base64
import os
import json
import asyncio
import subprocess
import tempfile
import time
import socket
import struct
import aiohttp
from typing import Optional, Dict, Any, Tuple, List

# Path to sing-box binary — resolve relative to this file's project
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_SINGBOX_DEFAULT_PATHS = [
    os.path.join(_SCRIPT_DIR, "sing-box.exe"),
    os.path.join(_SCRIPT_DIR, "bin", "sing-box.exe"),
    os.path.join(_SCRIPT_DIR, "sing-box"),
    os.path.join(_SCRIPT_DIR, "bin", "sing-box"),
    "/usr/local/bin/sing-box",
    "/usr/bin/sing-box",
    r"C:\Users\X1\.gemini\antigravity-ide\scratch\lucifer\sing-box\sing-box.exe",
    r"C:\tools\sing-box\sing-box.exe",
]

def find_singbox() -> Optional[str]:
    for p in _SINGBOX_DEFAULT_PATHS:
        if os.path.isfile(p):
            return p
    # Try PATH
    import shutil
    return shutil.which("sing-box")


def _build_transport(proxy: Dict[str, Any]) -> Optional[Dict]:
    net = proxy.get("transport", "tcp").lower()
    path = proxy.get("path", "/") or "/"
    host = proxy.get("host", "") or ""
    if net == "ws":
        t = {"type": "ws", "path": path}
        if host:
            t["headers"] = {"Host": host}
        return t
    elif net == "grpc":
        svc = path.lstrip("/") or "GunService"
        return {"type": "grpc", "service_name": svc}
    elif net == "h2":
        t = {"type": "http", "path": path}
        if host:
            t["host"] = [host]
        return t
    elif net == "httpupgrade":
        t = {"type": "httpupgrade", "path": path}
        if host:
            t["host"] = host
        return t
    return None  # tcp/kcp — no transport block needed


_VALID_UTLS_FPS = {
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
}
_VALID_VMESS_SEC = {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}


def _is_valid_reality_pbk(pbk: str) -> bool:
    if not pbk or any(ch.isspace() for ch in pbk):
        return False
    try:
        norm = pbk.strip().replace("-", "+").replace("_", "/")
        pad = (-len(norm)) % 4
        raw = base64.b64decode(norm + ("=" * pad), validate=True)
        return len(raw) == 32
    except Exception:
        return False


def _is_valid_reality_sid(sid: str) -> bool:
    if not sid:
        return True
    if len(sid) > 16 or len(sid) % 2 != 0:
        return False
    try:
        bytes.fromhex(sid)
        return True
    except Exception:
        return False


def _build_tls(proxy: Dict[str, Any]) -> Optional[Dict]:
    security = str(proxy.get("security", "none") or "none").lower()
    sni = str(proxy.get("sni", "") or proxy.get("host", "") or proxy.get("server", "")).strip()
    fp = str(proxy.get("fp", "") or "").strip().lower()
    fp_valid = fp if fp in _VALID_UTLS_FPS else ""
    if security == "reality":
        pbk = str(proxy.get("pbk", "") or "").strip()
        sid = str(proxy.get("sid", "") or "").strip()
        if not _is_valid_reality_pbk(pbk) or not _is_valid_reality_sid(sid):
            raise ValueError("Invalid Reality public_key or short_id")
        return {
            "enabled": True,
            "server_name": sni,
            "utls": {"enabled": True, "fingerprint": fp_valid or "chrome"},
            "reality": {
                "enabled": True,
                "public_key": pbk,
                "short_id": sid,
            },
        }
    elif security == "tls" or proxy.get("tls"):
        tls: Dict[str, Any] = {"enabled": True, "server_name": sni}
        if fp_valid:
            tls["utls"] = {"enabled": True, "fingerprint": fp_valid}
        return tls
    return None


def build_outbound(proxy: Dict[str, Any], tag: str = "proxy") -> Optional[Dict]:
    """Build sing-box outbound block from parsed proxy dict."""
    ptype = str(proxy.get("type", "") or "").lower()
    server = str(proxy.get("server", "") or "").strip()
    try:
        port = int(proxy.get("server_port", 443))
    except Exception:
        return None
    if not server or any(ch.isspace() for ch in server) or port <= 0 or port > 65535:
        return None

    try:
        tls = _build_tls(proxy)
    except ValueError:
        return None
    transport = _build_transport(proxy)

    if ptype == "vmess":
        uuid = str(proxy.get("uuid", "") or "").strip()
        if not uuid:
            return None
        sec = str(proxy.get("security", "auto") or "auto").lower()
        if sec not in _VALID_VMESS_SEC:
            sec = "auto"
        try:
            alter_id = max(0, int(proxy.get("alter_id", 0)))
        except Exception:
            alter_id = 0
        ob = {
            "type": "vmess",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": uuid,
            "security": sec,
            "alter_id": alter_id,
        }
        if tls:
            ob["tls"] = tls
        if transport:
            ob["transport"] = transport
        return ob

    elif ptype == "vless":
        uuid = str(proxy.get("uuid", "") or "").strip()
        if not uuid:
            return None
        ob = {
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": uuid,
        }
        if tls:
            ob["tls"] = tls
        if transport:
            ob["transport"] = transport
        return ob

    elif ptype == "trojan":
        password = str(proxy.get("password", "") or "")
        if not password:
            return None
        ob = {
            "type": "trojan",
            "tag": tag,
            "server": server,
            "server_port": port,
            "password": password,
        }
        # Trojan always TLS
        sni = str(proxy.get("sni", "") or server).strip()
        ob["tls"] = {"enabled": True, "server_name": sni}
        if transport:
            ob["transport"] = transport
        return ob

    return None


def build_multi_singbox_config(slot_proxies: List[Tuple[int, Dict[str, Any]]]) -> Optional[Dict]:
    """Build a single sing-box config with multiple SOCKS5 ports mapped 1-to-1 to distinct outbounds."""
    inbounds = []
    outbounds = []
    rules = []

    for idx, (socks_port, proxy) in enumerate(slot_proxies):
        if not proxy:
            continue
        raw_ob = proxy.get("outbound")
        outbound = dict(raw_ob) if isinstance(raw_ob, dict) else build_outbound(proxy, tag=f"proxy-{idx}")
        if not outbound:
            continue
        ob_tag = f"proxy-{idx}"
        in_tag = f"socks-in-{idx}"
        outbound["tag"] = ob_tag

        inbounds.append({
            "type": "socks",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": int(socks_port),
            "users": [],
        })
        outbounds.append(outbound)
        rules.append({
            "inbound": [in_tag],
            "outbound": ob_tag,
        })

    if not inbounds or not outbounds:
        return None

    outbounds.append({"type": "direct", "tag": "direct"})
    return {
        "log": {"level": "error", "output": ""},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": outbounds[0]["tag"],
        },
    }


def build_singbox_config(proxy: Dict[str, Any], socks_port: int = 10800) -> Optional[Dict]:
    """Build full sing-box config JSON dict for a single proxy port."""
    if not proxy:
        return None
    return build_multi_singbox_config([(socks_port, proxy)])


def kill_port(port: int):
    """Ensure no lingering process is listening on the target port."""
    try:
        import psutil
        for conn in psutil.net_connections(kind="inet"):
            if conn.laddr and conn.laddr.port == port and conn.status == "LISTEN":
                try:
                    p = psutil.Process(conn.pid)
                    p.kill()
                except Exception:
                    pass
    except Exception:
        pass

    if os.name == "nt":
        try:
            out = subprocess.check_output(f'netstat -ano -p tcp | findstr ":{port} "', shell=True).decode()
            for line in out.splitlines():
                if "LISTENING" in line:
                    parts = line.strip().split()
                    pid = parts[-1]
                    if pid.isdigit() and int(pid) != os.getpid():
                        subprocess.run(f"taskkill /F /PID {pid}", shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass


def _is_port_bound(port: int) -> bool:
    """Fast local TCP check to see if a port already has a listener."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.15)
    try:
        return s.connect_ex(("127.0.0.1", int(port))) == 0
    except Exception:
        return False
    finally:
        s.close()


class SingBoxProcess:
    """Manage a single sing-box process (sync and async safe, zero zombie processes)."""

    def __init__(self, singbox_path: str):
        self.singbox_path = singbox_path
        self._proc: Optional[subprocess.Popen] = None
        self._async_proc: Optional[asyncio.subprocess.Process] = None
        self._config_file: Optional[str] = None

    def _write_config(self, config: Dict) -> str:
        fd, path = tempfile.mkstemp(suffix=".json", prefix="sb_")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(config, f)
        except Exception:
            try:
                os.unlink(path)
            except Exception:
                pass
            raise
        self._config_file = path
        return path

    def _cleanup_config(self):
        if self._config_file and os.path.exists(self._config_file):
            try:
                os.unlink(self._config_file)
            except Exception:
                pass
        self._config_file = None

    def start(self, config: Dict, port: int) -> bool:
        """Write config to temp file and start sing-box synchronously. Returns True if started."""
        self.stop()
        try:
            path = self._write_config(config)
            cflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            self._proc = subprocess.Popen(
                [self.singbox_path, "run", "-c", path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=cflags,
            )
            time.sleep(0.05)
            if self._proc.poll() is not None:
                try:
                    self._proc.wait(timeout=1.0)
                except Exception:
                    pass
                self._proc = None
                if _is_port_bound(port):
                    kill_port(port)
                    self._proc = subprocess.Popen(
                        [self.singbox_path, "run", "-c", path],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=cflags,
                    )
                    time.sleep(0.05)
            ok = self._proc is not None and self._proc.poll() is None
            if not ok:
                self.stop()
            return ok
        except Exception:
            self.stop()
            return False

    async def async_start(self, config: Dict, port: int = 0) -> bool:
        """Non-blocking async startup for Railway/asyncio workers (no event loop stall)."""
        await self.async_stop()
        try:
            path = self._write_config(config)
            cflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            self._async_proc = await asyncio.create_subprocess_exec(
                self.singbox_path,
                "run",
                "-c",
                path,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                creationflags=cflags,
            )
            await asyncio.sleep(0.06)
            if self._async_proc.returncode is not None:
                try:
                    await asyncio.wait_for(self._async_proc.wait(), timeout=1.0)
                except Exception:
                    pass
                self._async_proc = None
                if port and _is_port_bound(port):
                    await asyncio.to_thread(kill_port, port)
                    self._async_proc = await asyncio.create_subprocess_exec(
                        self.singbox_path,
                        "run",
                        "-c",
                        path,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                        creationflags=cflags,
                    )
                    await asyncio.sleep(0.06)
            ok = self._async_proc is not None and self._async_proc.returncode is None
            if not ok:
                await self.async_stop()
            return ok
        except Exception:
            await self.async_stop()
            return False

    def stop(self):
        if self._proc:
            try:
                if self._proc.poll() is None:
                    self._proc.kill()
                self._proc.wait(timeout=2.0)
            except Exception:
                pass
            self._proc = None
        if self._async_proc:
            try:
                if self._async_proc.returncode is None:
                    self._async_proc.kill()
            except Exception:
                pass
            self._async_proc = None
        self._cleanup_config()

    async def async_stop(self):
        if self._async_proc:
            try:
                if self._async_proc.returncode is None:
                    self._async_proc.kill()
                await asyncio.wait_for(self._async_proc.wait(), timeout=2.0)
            except Exception:
                pass
            self._async_proc = None
        if self._proc:
            await asyncio.to_thread(self.stop)
            return
        self._cleanup_config()

    def is_running(self) -> bool:
        if self._async_proc is not None:
            return self._async_proc.returncode is None
        return self._proc is not None and self._proc.poll() is None


# ── Fast Pre-flight TCP Check (Stage 1) ───────────────────────────────────────
async def fast_tcp_check(host: str, port: int, timeout: float = 1.2) -> bool:
    """Stage 1: Pre-flight TCP check on server:port. Skips singbox creation if host is unreachable."""
    if not host or not port:
        return False
    try:
        coro = asyncio.open_connection(host, int(port))
        _, writer = await asyncio.wait_for(coro, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


# ── Fast Liveness 204 Probe (Stage 2) ─────────────────────────────────────────
async def check_liveness_socks(
    socks_port: int,
    url: str = "http://cp.cloudflare.com/generate_204",
    timeout: float = 2.0,
) -> Tuple[bool, int]:
    """Stage 2: Fast zero-byte 204 probe via SOCKS5. Returns (is_alive, latency_ms)."""
    proxy_url = f"socks5://127.0.0.1:{socks_port}"
    t0 = time.monotonic()
    try:
        from aiohttp_socks import ProxyConnector
        conn = ProxyConnector.from_url(proxy_url)
        t_obj = aiohttp.ClientTimeout(total=timeout, connect=timeout, sock_connect=timeout, sock_read=timeout)
        async with aiohttp.ClientSession(connector=conn, timeout=t_obj) as session:
            async with session.get(url, allow_redirects=False) as resp:
                lat = int((time.monotonic() - t0) * 1000)
                return (resp.status == 204, lat)
    except Exception:
        return (False, 0)


# ── SOCKS5 UDP Check ─────────────────────────────────────────────────────────
def sync_check_udp(socks_port: int, timeout: float = 2.0) -> Tuple[bool, int]:
    """Test SOCKS5 UDP Associate: sends DNS query (1.1.1.1:53) through UDP relay."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(("127.0.0.1", socks_port))
        s.sendall(b"\x05\x01\x00")
        resp = s.recv(2)
        if resp != b"\x05\x00":
            return False, 0

        # UDP Associate request: 05 03 00 01 00 00 00 00 00 00
        s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        resp = s.recv(10)
        if len(resp) < 10 or resp[1] != 0:
            return False, 0

        relay_ip = socket.inet_ntoa(resp[4:8])
        if relay_ip == "0.0.0.0":
            relay_ip = "127.0.0.1"
        relay_port = struct.unpack("!H", resp[8:10])[0]

        # DNS Query for google.com (A record)
        dns_query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"
        socks_udp_hdr = b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53)
        packet = socks_udp_hdr + dns_query

        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(timeout)
        t0 = time.monotonic()
        u.sendto(packet, (relay_ip, relay_port))
        data, _ = u.recvfrom(4096)
        lat = int((time.monotonic() - t0) * 1000)
        u.close()
        return (len(data) > 0, lat)
    except Exception:
        return False, 0
    finally:
        s.close()


# ── Google Cleanliness Check ──────────────────────────────────────────────────
async def check_google_clean(socks_port: int, timeout: float = 2.5) -> bool:
    """Test fast HTTP 204 to google.com to ensure IP is clean and not blocked by Google."""
    proxy_url = f"socks5://127.0.0.1:{socks_port}"
    try:
        from aiohttp_socks import ProxyConnector
        conn = ProxyConnector.from_url(proxy_url)
        t_obj = aiohttp.ClientTimeout(total=timeout, connect=timeout)
        async with aiohttp.ClientSession(connector=conn, timeout=t_obj) as session:
            async with session.get("http://www.google.com/generate_204", allow_redirects=False) as resp:
                return resp.status == 204
    except Exception:
        return False


# ── IP, ISP & Residential Check ───────────────────────────────────────────────
async def check_ip_via_socks(socks_port: int, timeout: float = 4.0) -> Optional[Dict]:
    """
    Get IP, Country, ISP and Residential status via SOCKS5 on localhost:socks_port.
    1. Queries ip-api.com for detailed ASN, ISP and residential classification.
    2. Fallbacks to Cloudflare trace if ip-api fails.
    """
    proxy_url = f"socks5://127.0.0.1:{socks_port}"
    try:
        from aiohttp_socks import ProxyConnector
        conn = ProxyConnector.from_url(proxy_url)
        t_obj = aiohttp.ClientTimeout(total=timeout, connect=timeout, sock_connect=timeout, sock_read=timeout)
        async with aiohttp.ClientSession(connector=conn, timeout=t_obj) as session:
            # 1. Query ip-api for full ISP, Geolocation, Timezone & Residential info
            try:
                async with session.get(
                    "http://ip-api.com/json/?fields=status,query,country,countryCode,regionName,city,timezone,isp,org,as,mobile,proxy,hosting",
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data.get("status") == "success" and data.get("query"):
                            is_hosting = data.get("hosting", True)
                            is_proxy = data.get("proxy", False)
                            is_mobile = data.get("mobile", False)
                            is_resi = (not is_hosting and not is_proxy) or is_mobile

                            # CleanIP.io Purity Score & Grade calculation (0-100, F to A)
                            if is_mobile:
                                clean_score = 92
                                clean_grade = "A"
                                risk_str = "🟢 Grade A (Mobile Clean 92/100)"
                            elif is_resi:
                                clean_score = 82
                                clean_grade = "A"
                                risk_str = "🟢 Grade A (Residential Clean 82/100)"
                            elif is_hosting and not is_proxy:
                                clean_score = 55
                                clean_grade = "C"
                                risk_str = "🟡 Grade C (Clean Datacenter 55/100)"
                            else:
                                clean_score = 20
                                clean_grade = "F"
                                risk_str = "🔴 Grade F (Proxy/Blocklist Risk 20/100)"

                            return {
                                "ip": data.get("query"),
                                "country_code": data.get("countryCode", "").upper(),
                                "country_name": data.get("country", ""),
                                "city": data.get("city", ""),
                                "region": data.get("regionName", ""),
                                "timezone": data.get("timezone", ""),
                                "isp": data.get("isp", ""),
                                "org": data.get("org", ""),
                                "as": data.get("as", ""),
                                "is_resi": is_resi,
                                "is_mobile": is_mobile,
                                "clean_score": clean_score,
                                "clean_grade": clean_grade,
                                "risk_est": risk_str,
                            }
            except Exception:
                pass

            # 2. Fallback to Cloudflare trace
            async with session.get("https://cloudflare.com/cdn-cgi/trace") as resp:
                if resp.status == 200:
                    text = await resp.text()
                    d = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
                    ip = d.get("ip")
                    cc = d.get("loc", "").upper()
                    if ip and cc:
                        return {
                            "ip": ip,
                            "country_code": cc,
                            "country_name": cc,
                            "city": "",
                            "region": "",
                            "timezone": "",
                            "isp": "",
                            "org": "",
                            "as": "",
                            "is_resi": False,
                            "is_mobile": False,
                            "risk_est": "🟡 UNKNOWN",
                        }
    except Exception:
        pass

    return await _check_ip_via_curl(socks_port, timeout)


async def _check_ip_via_curl(socks_port: int, timeout: float = 4.0) -> Optional[Dict]:
    """Fallback IP check using curl with Cloudflare trace."""
    try:
        t_int = max(1, int(timeout))
        curl_bin = "curl.exe" if os.name == "nt" else "curl"
        proc = await asyncio.create_subprocess_exec(
            curl_bin, "-s", "-k",
            "--connect-timeout", str(t_int),
            "--max-time", str(t_int),
            "--socks5-hostname", f"127.0.0.1:{socks_port}",
            "https://cloudflare.com/cdn-cgi/trace",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout + 0.8)
        if stdout:
            text = stdout.decode("utf-8", errors="ignore")
            d = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
            ip = d.get("ip")
            cc = d.get("loc", "").upper()
            if ip and cc:
                return {
                    "ip": ip,
                    "country_code": cc,
                    "country_name": cc,
                    "isp": "",
                    "org": "",
                    "as": "",
                    "is_resi": False,
                }
    except Exception:
        pass
    return None


async def check_cf_trace_via_socks(socks_port: int, timeout: float = 3.5) -> Optional[Dict[str, Any]]:
    """Fast IP & Country lookup via Cloudflare trace (no rate limit, ideal for bulk GT login scanning)."""
    proxy_url = f"socks5://127.0.0.1:{socks_port}"
    try:
        from aiohttp_socks import ProxyConnector
        conn = ProxyConnector.from_url(proxy_url)
        t_obj = aiohttp.ClientTimeout(total=timeout, connect=timeout, sock_connect=timeout, sock_read=timeout)
        async with aiohttp.ClientSession(connector=conn, timeout=t_obj) as session:
            async with session.get("https://cloudflare.com/cdn-cgi/trace") as resp:
                if resp.status == 200:
                    text = await resp.text(errors="ignore")
                    d = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
                    ip = d.get("ip", "").strip()
                    cc = d.get("loc", "").strip().upper()
                    if ip:
                        return {
                            "ip": ip,
                            "country_code": cc or "??",
                            "country_name": cc or "??",
                            "city": "",
                            "region": "",
                            "timezone": "",
                            "isp": "",
                            "org": "",
                            "as": "",
                            "is_resi": False,
                            "clean_score": 50,
                            "clean_grade": "GT",
                            "risk_est": "GT Login TCP",
                        }
    except Exception:
        pass
    return None


async def check_growtopia_login_clean(
    socks_port: int,
    timeout: float = 7.5,
    require_google: bool = True,
) -> Tuple[bool, str, int]:
    """
    Tests whether a SOCKS5 proxy passes Growtopia login endpoints without WAF 403
    (TCP/HTTPS only, no UDP required):
      1. Optional Google 204 reachability (for Google OAuth page)
      2. login.growtopiagame.com/player/login/dashboard (fast WAF 403 rejection)
      3. www.growtopia1.com/growtopia/server_data.php (200 + meta|)
    Returns (ok, status_detail, dashboard_latency_ms).
    """
    proxy_url = f"socks5://127.0.0.1:{socks_port}"
    try:
        from aiohttp_socks import ProxyConnector
        conn = ProxyConnector.from_url(proxy_url)
        t_obj = aiohttp.ClientTimeout(total=timeout, connect=min(4.5, timeout), sock_connect=min(4.5, timeout), sock_read=timeout)
        async with aiohttp.ClientSession(connector=conn, timeout=t_obj) as session:
            if require_google:
                async with session.get("http://www.google.com/generate_204", allow_redirects=False) as g_resp:
                    if g_resp.status != 204:
                        return (False, f"Google HTTP {g_resp.status}", 0)

            t_dash = time.monotonic()
            async with session.get(
                "https://login.growtopiagame.com/player/login/dashboard",
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
                    ),
                },
                allow_redirects=False,
            ) as l_resp:
                l_body = await l_resp.text(errors="ignore")
                if l_resp.status == 403 or "403 Forbidden" in l_body or "Request blocked" in l_body:
                    return (False, "WAF 403 Blocked", 0)
                if l_resp.status not in (200, 301, 302, 303, 307, 308):
                    return (False, f"dashboard HTTP {l_resp.status}", 0)
                dash_status = l_resp.status
                lat = int((time.monotonic() - t_dash) * 1000)

            async with session.post(
                "https://www.growtopia1.com/growtopia/server_data.php",
                data=b"version=5.63&platform=0&protocol=237",
                headers={
                    "User-Agent": "UbiServices_SDK_2022.9.9_PC64_ansi_static",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            ) as s_resp:
                s_body = await s_resp.text(errors="ignore")
                if s_resp.status != 200 or "meta|" not in s_body:
                    return (False, f"server_data HTTP {s_resp.status}", 0)

            return (True, f"HTTP {dash_status} (ALLOWED)", lat)
    except Exception as exc:
        return (False, type(exc).__name__, 0)
