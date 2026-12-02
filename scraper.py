"""
scraper.py - Fetch free V2Ray/VLESS/VMess/Trojan configs from GitHub public repos.
Focused on Asia (HK, SG, JP, ID, TW, KR, MY, TH, VN, PH, IN, MO, KH) with verified active feeds.
"""
import os
import asyncio
import aiohttp
from typing import List, Dict, Any

from parser import parse_subscription, parse_uri

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
}

SOURCES_FILE = os.path.join(os.path.dirname(__file__), "sources.txt")

# Verified active 200 OK fallback sources (Focused on Asia)
SUBSCRIPTION_SOURCES = [
    # ── [1] Dedicated Hong Kong (HK) Priority Feeds ───────────────────────────
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/working/countries/Hong%20Kong%20SAR%20China.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/HK.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/self/tested/HK.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/HK/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/v2ray-base64-HK.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Hong_Kong.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayScrapeByCountry/main/Countries/Hong_Kong.txt",
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/HK.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/HK.txt",
    "https://raw.githubusercontent.com/onlyactions/proxy-scanner/main/subs/by-country/HK.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Hong_Kong.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/HK.txt",
    "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-country/Hong_Kong.txt",
    "https://raw.githubusercontent.com/Mokafela/Config-Finder/master/split/sub-HK.txt",

    # ── [2] Dedicated Singapore (SG) Priority Feeds ───────────────────────────
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/working/countries/Singapore.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/SG/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/v2ray-base64-SG.txt",
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/SG.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/SG.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/self/tested/SG.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayScrapeByCountry/main/Countries/Singapore.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Singapore.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/SG.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Singapore.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/SG.txt",
    "https://raw.githubusercontent.com/onlyactions/proxy-scanner/main/subs/by-country/SG.txt",
    "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-country/Singapore.txt",
    "https://raw.githubusercontent.com/Mokafela/Config-Finder/master/split/sub-SG.txt",
    "https://raw.githubusercontent.com/sinavm/SVM/main/lite/subscriptions/location/normal/SG",

    # ── [3] Dedicated Japan (JP) Priority Feeds ───────────────────────────────
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/JP.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/JP.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/self/tested/JP.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/JP/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/JP/v2ray-base64-0002.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/v2ray-base64-JP.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/JP.txt",
    "https://raw.githubusercontent.com/onlyactions/proxy-scanner/main/subs/by-country/JP.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayScrapeByCountry/main/Countries/Japan.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Japan.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Japan.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/JP.txt",
    "https://raw.githubusercontent.com/sinavm/SVM/main/lite/subscriptions/location/normal/JP",
    "https://raw.githubusercontent.com/Mokafela/Config-Finder/master/split/sub-JP.txt",

    # ── [4] Dedicated Indonesia (ID) Priority Feeds ───────────────────────────
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/working/countries/Indonesia.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/ID.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/self/tested/ID.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/ID/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/v2ray-base64-ID.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/ID.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Indonesia.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayScrapeByCountry/main/Countries/Indonesia.txt",
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/ID.txt",

    # ── [5] Dedicated South Korea (KR) & Taiwan (TW) Feeds ────────────────────
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/working/countries/South%20Korea.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/working/countries/Taiwan.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/KR/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/v2ray-base64-KR.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/KR.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/TW.txt",
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/KR.txt",
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/TW.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/South_Korea.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Taiwan.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/KR.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/TW.txt",

    # ── [6] Asian Daily Blogs & Verified Mega Aggregators ─────────────────────
    "https://raw.githubusercontent.com/xiaoji235/airport-free/main/v2ray.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/nodev2ray.txt",
    "https://raw.githubusercontent.com/yitong2333/proxy-minging/main/v2ray.txt",
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/ezgy1984/Aggregated-Split-ProxyList/main/all_working.txt",
    "https://raw.githubusercontent.com/ezgy1984/Aggregated-Split-ProxyList/main/top1000_active.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/vless.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/best.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/all_valid_proxies.txt",
]

# Country hint matching rules (URL path fragments & node remark/server tokens)
_COUNTRY_URL_RULES = (
    ("HK", ("/HK.TXT", "SUB-HK.TXT", "HONG_KONG.TXT", "HONG-KONG.TXT", "HONG%20KONG", "COUNTRY/HK", "/HK/", "V2RAY-BASE64-HK.TXT")),
    ("SG", ("/SG.TXT", "SUB-SG.TXT", "SINGAPORE.TXT", "COUNTRY/SG", "/SG/", "LOCATION/NORMAL/SG", "V2RAY-BASE64-SG.TXT")),
    ("JP", ("/JP.TXT", "SUB-JP.TXT", "JAPAN.TXT", "COUNTRY/JP", "/JP/", "LOCATION/NORMAL/JP", "V2RAY-BASE64-JP.TXT")),
    ("ID", ("/ID.TXT", "SUB-ID.TXT", "INDONESIA.TXT", "COUNTRY/ID", "/ID/", "V2RAY-BASE64-ID.TXT")),
    ("TW", ("/TW.TXT", "SUB-TW.TXT", "TAIWAN.TXT", "COUNTRY/TW", "/TW/", "V2RAY-BASE64-TW.TXT")),
    ("KR", ("/KR.TXT", "SUB-KR.TXT", "SOUTH_KOREA.TXT", "SOUTH%20KOREA", "COUNTRY/KR", "/KR/", "V2RAY-BASE64-KR.TXT")),
    ("MY", ("/MY.TXT", "SUB-MY.TXT", "MALAYSIA.TXT", "COUNTRY/MY", "/MY/", "V2RAY-BASE64-MY.TXT")),
    ("TH", ("/TH.TXT", "SUB-TH.TXT", "THAILAND.TXT", "COUNTRY/TH", "/TH/", "V2RAY-BASE64-TH.TXT")),
    ("VN", ("/VN.TXT", "SUB-VN.TXT", "VIETNAM.TXT", "COUNTRY/VN", "/VN/", "V2RAY-BASE64-VN.TXT")),
    ("PH", ("/PH.TXT", "SUB-PH.TXT", "PHILIPPINES.TXT", "COUNTRY/PH", "/PH/", "V2RAY-BASE64-PH.TXT")),
    ("IN", ("/IN.TXT", "SUB-IN.TXT", "INDIA.TXT", "COUNTRY/IN", "/IN/", "V2RAY-BASE64-IN.TXT")),
    ("MO", ("MACAO%20SAR", "/MO.TXT", "COUNTRY/MO", "/MO/")),
    ("KH", ("CAMBODIA.TXT", "/KH.TXT", "COUNTRY/KH", "/KH/")),
    ("US", ("/US.TXT", "CONF-US.TXT", "SUB-US.TXT", "UNITED_STATES.TXT", "COUNTRY/US", "/US/", "V2RAY-BASE64-US.TXT")),
)

_COUNTRY_NAME_RULES = (
    ("HK", ("\U0001f1ed\U0001f1f0", "[HK]", "HK-", "-HK", "HK_", "_HK", "HONG KONG", "HONGKONG", "HKG", "HK ", " HK", "香港")),
    ("SG", ("\U0001f1f8\U0001f1ec", "[SG]", "SG-", "-SG", "SG_", "_SG", "SINGAPORE", "SIN ", " SG ", "SGP", "新加坡", "狮城")),
    ("JP", ("\U0001f1ef\U0001f1f5", "[JP]", "JP-", "-JP", "JP_", "_JP", "JAPAN", "TOKYO", "OSAKA", "日本", "东京")),
    ("ID", ("\U0001f1ee\U0001f1e9", "[ID]", "ID-", "-ID", "ID_", "_ID", "INDONESIA", "JAKARTA", " ID ")),
    ("TW", ("\U0001f1f9\U0001f1fc", "[TW]", "TW-", "-TW", "TW_", "_TW", "TAIWAN", "TAIPEI", "TW ", " TW", "台湾", "台灣")),
    ("KR", ("\U0001f1f0\U0001f1f7", "[KR]", "KR-", "-KR", "KR_", "_KR", "KOREA", "SEOUL", "KR ", " KR", "韩国", "韓國")),
    ("MY", ("\U0001f1f2\U0001f1fe", "[MY]", "MY-", "-MY", "MY_", "_MY", "MALAYSIA", "KUALA LUMPUR", "马来西亚")),
    ("TH", ("\U0001f1f9\U0001f1ed", "[TH]", "TH-", "-TH", "TH_", "_TH", "THAILAND", "BANGKOK", "泰国")),
    ("VN", ("\U0001f1fb\U0001f1f3", "[VN]", "VN-", "-VN", "VN_", "_VN", "VIETNAM", "HO CHI MINH", "HANOI", "越南")),
    ("PH", ("\U0001f1f5\U0001f1ed", "[PH]", "PH-", "-PH", "PH_", "_PH", "PHILIPPINES", "MANILA", "菲律宾")),
    ("IN", ("\U0001f1ee\U0001f1f3", "[IN]", "IN-", "-IN", "IN_", "_IN", "INDIA", "MUMBAI", "DELHI", "BANGALORE", "印度")),
    ("US", ("\U0001f1fa\U0001f1f8", "[US]", "US-", "-US", "US_", "_US", " US ", "UNITED STATES", "USA", "AMERICA", "US|", "|US", "(US)")),
)


def get_all_sources(extra_urls: List[str] | None = None) -> List[str]:
    """Combines built-in subscription sources with custom URLs from sources.txt and optional extra_urls."""
    sources = list(SUBSCRIPTION_SOURCES)
    if os.path.isfile(SOURCES_FILE):
        try:
            with open(SOURCES_FILE, "r", encoding="utf-8") as f:
                for line in f:
                    u = line.strip()
                    if u and not u.startswith("#") and u.startswith("http") and u not in sources:
                        sources.append(u)
        except Exception:
            pass
    if extra_urls:
        for u in extra_urls:
            u_clean = u.strip()
            if u_clean and not u_clean.startswith("#") and u_clean.startswith("http") and u_clean not in sources:
                sources.append(u_clean)
    return sources


async def fetch_remote_sources_list(session: aiohttp.ClientSession, remote_url: str) -> List[str]:
    """Fetch remote sources list from GitHub raw / Gist URL (bypassing cache)."""
    if not remote_url:
        return []
    try:
        import time
        sep = "&" if "?" in remote_url else "?"
        url = f"{remote_url}{sep}_cb={int(time.time())}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10), ssl=False) as resp:
            if resp.status == 200:
                text = await resp.text(errors="ignore")
                urls = []
                for line in text.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and line.startswith("http"):
                        urls.append(line)
                return urls
    except Exception:
        pass
    return []


def _match_hint(text_upper: str, rules) -> str:
    for cc, tokens in rules:
        if any(tok in text_upper for tok in tokens):
            return cc
    return ""


def _tag_hints(parsed: List[Dict[str, Any]], url: str):
    """Tags proxy entries with geo-region hints based on source URL and proxy names."""
    url_hint = _match_hint(url.upper(), _COUNTRY_URL_RULES)
    for p in parsed:
        if url_hint:
            p["hint_country"] = url_hint
        else:
            name_upper = (p.get("name", "") + " " + p.get("server", "")).upper()
            hint = _match_hint(name_upper, _COUNTRY_NAME_RULES)
            if hint:
                p["hint_country"] = hint


async def fetch_source(session: aiohttp.ClientSession, url: str) -> List[Dict[str, Any]]:
    """Fetch one subscription URL and parse all proxy configs from it."""
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=25, connect=8), ssl=False) as resp:
            if resp.status != 200:
                return []
            text = await resp.text(errors="ignore")
            parsed = parse_subscription(text)
            _tag_hints(parsed, url)
            return parsed
    except Exception:
        # Fallback to urllib with unverified SSL if aiohttp fails on this VPS
        try:
            import urllib.request, ssl
            ctx = ssl._create_unverified_context()
            req = urllib.request.Request(url, headers=HEADERS)
            loop = asyncio.get_event_loop()
            def _sync_fetch():
                with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                    return r.read().decode("utf-8", errors="ignore")
            text = await loop.run_in_executor(None, _sync_fetch)
            parsed = parse_subscription(text)
            _tag_hints(parsed, url)
            return parsed
        except Exception:
            return []


async def scrape_all(
    regions: List[str] | None = None,
    on_progress=None,
    custom_sources: List[str] | None = None,
) -> List[Dict[str, Any]]:
    """
    Fetch all subscription sources and return parsed proxy dicts.
    Returns all parsed proxies (deduped by type/server/port/uuid).
    """
    all_urls = custom_sources if custom_sources is not None else get_all_sources()

    connector = aiohttp.TCPConnector(ssl=False, limit=35)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        tasks = [fetch_source(session, url) for url in all_urls]
        results_list = await asyncio.gather(*tasks, return_exceptions=True)

    # Deduplicate by (type, server, port, uuid/password)
    seen = set()
    combined = []
    source_counts = []
    for res in results_list:
        if isinstance(res, Exception) or not isinstance(res, list):
            source_counts.append(0)
            continue
        count = 0
        for item in res:
            key = (
                item.get("type", ""),
                item.get("server", ""),
                item.get("server_port", 0),
                item.get("uuid", item.get("password", "")),
            )
            if key not in seen and item.get("server"):
                seen.add(key)
                combined.append(item)
                count += 1
        source_counts.append(count)

    if on_progress:
        on_progress(source_counts)

    return combined


if __name__ == "__main__":
    async def test():
        all_urls = get_all_sources()
        print(f"Scraping from {len(all_urls)} subscription sources...")
        proxies = await scrape_all()
        by_type = {}
        by_hint = {}
        direct_tcp = 0
        for p in proxies:
            t = p.get("type", "?")
            by_type[t] = by_type.get(t, 0) + 1
            hc = p.get("hint_country")
            if hc:
                by_hint[hc] = by_hint.get(hc, 0) + 1
            if p.get("transport") != "ws":
                direct_tcp += 1

        print(f"Total Unique Proxies Scraped: {len(proxies)}")
        print(f"Direct TCP / Non-WS Nodes   : {direct_tcp}")
        print("By Protocol:")
        for t, c in sorted(by_type.items()):
            print(f"  {t}: {c}")
        print("By Asia Hint Country:")
        for hc, c in sorted(by_hint.items(), key=lambda x: -x[1]):
            print(f"  {hc}: {c}")

    asyncio.run(test())
