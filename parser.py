"""
parser.py - Parse vmess:// and vless:// URIs into dicts for sing-box config generation.
"""
import json
import base64
import re
import urllib.parse
from typing import Optional, Dict, Any, List


def _b64decode(s: str) -> bytes:
    """Tolerant base64 decode (adds padding if needed)."""
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = 4 - len(s) % 4
    if pad != 4:
        s += "=" * pad
    return base64.b64decode(s)


def parse_vmess(uri: str) -> Optional[Dict[str, Any]]:
    """Parse vmess://BASE64 URI."""
    try:
        raw = uri[len("vmess://"):]
        data = json.loads(_b64decode(raw).decode("utf-8"))
        port = int(data.get("port", 443))
        ps = str(data.get("ps", "")).strip()  # remark/name
        net = str(data.get("net", "tcp")).lower()
        tls = str(data.get("tls", "")).lower() == "tls"
        return {
            "type": "vmess",
            "name": ps or f"{data.get('add')}:{port}",
            "server": str(data.get("add", "")),
            "server_port": port,
            "uuid": str(data.get("id", "")),
            "security": str(data.get("scy", "auto")).lower() or "auto",
            "alter_id": int(data.get("aid", 0)),
            "transport": net,
            "path": str(data.get("path", "/")),
            "host": str(data.get("host", "")),
            "sni": str(data.get("sni", data.get("host", ""))),
            "tls": tls,
            "country": "",
        }
    except Exception:
        return None


def parse_vless(uri: str) -> Optional[Dict[str, Any]]:
    """Parse vless://UUID@host:port?params#name URI."""
    try:
        # vless://uuid@host:port?key=val#remark
        rest = uri[len("vless://"):]
        if "#" in rest:
            rest, name = rest.rsplit("#", 1)
            name = urllib.parse.unquote(name).strip()
        else:
            name = ""
        if "?" in rest:
            rest, qs = rest.split("?", 1)
            params = dict(urllib.parse.parse_qsl(qs))
        else:
            params = {}
        uuid, hostport = rest.split("@", 1)
        # handle IPv6
        if hostport.startswith("["):
            bracket_end = hostport.index("]")
            host = hostport[1:bracket_end]
            port = int(hostport[bracket_end + 2:])
        else:
            host, port_s = hostport.rsplit(":", 1)
            port = int(port_s)

        security = params.get("security", "none").lower()
        net = params.get("type", "tcp").lower()
        sni = params.get("sni", params.get("host", host))
        fp = params.get("fp", "")
        path = urllib.parse.unquote(params.get("path", "/"))
        h = params.get("host", "")
        pbk = params.get("pbk", "")  # reality publicKey
        sid = params.get("sid", "")  # reality shortId
        spx = params.get("spx", "")

        return {
            "type": "vless",
            "name": name or f"{host}:{port}",
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "transport": net,
            "path": path,
            "host": h,
            "security": security,  # "tls" / "reality" / "none"
            "sni": sni,
            "fp": fp,
            "pbk": pbk,
            "sid": sid,
            "spx": spx,
            "tls": security in ("tls", "reality"),
            "country": "",
        }
    except Exception:
        return None


def parse_trojan(uri: str) -> Optional[Dict[str, Any]]:
    """Parse trojan://password@host:port?params#name URI."""
    try:
        rest = uri[len("trojan://"):]
        if "#" in rest:
            rest, name = rest.rsplit("#", 1)
            name = urllib.parse.unquote(name).strip()
        else:
            name = ""
        if "?" in rest:
            rest, qs = rest.split("?", 1)
            params = dict(urllib.parse.parse_qsl(qs))
        else:
            params = {}
        password, hostport = rest.split("@", 1)
        host, port_s = hostport.rsplit(":", 1)
        port = int(port_s)
        net = params.get("type", "tcp").lower()
        sni = params.get("sni", host)
        path = urllib.parse.unquote(params.get("path", "/"))
        h = params.get("host", "")
        return {
            "type": "trojan",
            "name": name or f"{host}:{port}",
            "server": host,
            "server_port": port,
            "password": urllib.parse.unquote(password),
            "transport": net,
            "path": path,
            "host": h,
            "sni": sni,
            "tls": True,
            "country": "",
        }
    except Exception:
        return None


def parse_uri(uri: str) -> Optional[Dict[str, Any]]:
    uri = uri.strip()
    if uri.startswith("vmess://"):
        return parse_vmess(uri)
    elif uri.startswith("vless://"):
        return parse_vless(uri)
    elif uri.startswith("trojan://"):
        return parse_trojan(uri)
    return None


def parse_subscription(text: str) -> List[Dict[str, Any]]:
    """
    Parse a subscription response — either:
      - base64 encoded list of URIs
      - plain text list of URIs
    Returns list of parsed proxy dicts.
    """
    results = []
    text = text.strip()

    # Try base64 decode first
    decoded = None
    try:
        decoded = _b64decode(text).decode("utf-8", errors="ignore")
    except Exception:
        pass

    lines_to_try = []
    if decoded and any(p in decoded for p in ("vmess://", "vless://", "trojan://", "ss://")):
        lines_to_try = decoded.splitlines()
    else:
        lines_to_try = text.splitlines()

    for line in lines_to_try:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        p = parse_uri(line)
        if not p and len(line) > 30 and not line.startswith(("http", "/")):
            try:
                sub_dec = _b64decode(line).decode("utf-8", errors="ignore").strip()
                if any(p_str in sub_dec for p_str in ("vmess://", "vless://", "trojan://")):
                    for sub_line in sub_dec.splitlines():
                        sub_p = parse_uri(sub_line.strip())
                        if sub_p:
                            results.append(sub_p)
                    continue
            except Exception:
                pass
        if p:
            results.append(p)

    return results


if __name__ == "__main__":
    test = "vless://abc123@example.com:443?security=tls&type=ws&path=%2Fwspath&host=cdn.example.com&sni=example.com#TestNode"
    print(parse_vless(test))
