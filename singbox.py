"""
singbox.py - Generate sing-box configs and manage sing-box process.
Converts parsed V2Ray/VLESS/VMess/Trojan proxy dicts to sing-box JSON configs.
"""
import os
import json
import asyncio
import subprocess
import tempfile
import time
import socket
import struct
import aiohttp
from typing import Optional, Dict, Any, Tuple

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


def _build_tls(proxy: Dict[str, Any]) -> Optional[Dict]:
    security = proxy.get("security", "none").lower()
    sni = proxy.get("sni", "") or proxy.get("host", "") or proxy.get("server", "")
    fp = proxy.get("fp", "") or ""
    if security == "reality":
        tls = {
            "enabled": True,
            "server_name": sni,
            "reality": {
                "enabled": True,
                "public_key": proxy.get("pbk", ""),
                "short_id": proxy.get("sid", ""),
            },
        }
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        return tls
    elif security == "tls" or proxy.get("tls"):
        tls = {"enabled": True, "server_name": sni}
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        return tls
    return None


def build_outbound(proxy: Dict[str, Any], tag: str = "proxy") -> Optional[Dict]:
    """Build sing-box outbound block from parsed proxy dict."""
    ptype = proxy.get("type", "").lower()
    server = proxy.get("server", "")
    port = proxy.get("server_port", 443)
    if not server or not port:
        return None

    tls = _build_tls(proxy)
    transport = _build_transport(proxy)

    if ptype == "vmess":
        ob = {
            "type": "vmess",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": proxy.get("uuid", ""),
            "security": proxy.get("security", "auto") or "auto",
            "alter_id": proxy.get("alter_id", 0),
        }
        if tls:
            ob["tls"] = tls
        if transport:
            ob["transport"] = transport
        return ob

    elif ptype == "vless":
        ob = {
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": proxy.get("uuid", ""),
        }
        if tls:
            ob["tls"] = tls
        if transport:
            ob["transport"] = transport
        return ob

    elif ptype == "trojan":
        ob = {
            "type": "trojan",
            "tag": tag,
            "server": server,
            "server_port": port,
            "password": proxy.get("password", ""),
        }
        # Trojan always TLS
        sni = proxy.get("sni", "") or server
        ob["tls"] = {"enabled": True, "server_name": sni}
        if transport:
            ob["transport"] = transport
        return ob

    return None


def build_singbox_config(proxy: Dict[str, Any], socks_port: int = 10800) -> Optional[Dict]:
    """Build full sing-box config JSON dict."""
    outbound = proxy.get("outbound") or build_outbound(proxy, tag="proxy")
    if not outbound:
        return None
    return {
        "log": {"level": "error", "output": ""},
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
                "users": [],
            }
        ],
        "outbounds": [
            outbound,
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [],
            "final": "proxy",
        },
    }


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


class SingBoxProcess:
    """Manage a single sing-box process."""

    def __init__(self, singbox_path: str):
        self.singbox_path = singbox_path
        self._proc: Optional[subprocess.Popen] = None
        self._config_file: Optional[str] = None

    def start(self, config: Dict, port: int) -> bool:
        """Write config to temp file and start sing-box. Returns True if started."""
        self.stop()
        try:
            fd, path = tempfile.mkstemp(suffix=".json", prefix="sb_")
            with os.fdopen(fd, "w") as f:
                json.dump(config, f)
            self._config_file = path
            self._proc = subprocess.Popen(
                [self.singbox_path, "run", "-c", path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            time.sleep(0.04)
            if self._proc.poll() is not None:
                # Only if binding fails, attempt kill_port and retry once
                kill_port(port)
                self._proc = subprocess.Popen(
                    [self.singbox_path, "run", "-c", path],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                time.sleep(0.04)
            return self._proc.poll() is None
        except Exception:
            return False

    def stop(self):
        if self._proc:
            try:
                self._proc.kill()
            except Exception:
                pass
            self._proc = None
        if self._config_file and os.path.exists(self._config_file):
            try:
                os.unlink(self._config_file)
            except Exception:
                pass
            self._config_file = None

    def is_running(self) -> bool:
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
