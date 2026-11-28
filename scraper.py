"""
scraper.py - Fetch free V2Ray/VLESS/VMess configs from GitHub public repos.
Includes dedicated US feeds, direct Non-Cloudflare feeds, and high-frequency Telegram aggregators.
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

# GitHub raw URLs — verified active 200 OK sources (Focused on Hong Kong & Asia)
SUBSCRIPTION_SOURCES = [
    # ── [1] Dedicated Hong Kong (HK) Priority Feeds ───────────────────────────
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/HK.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/HK/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Hong_Kong.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayScrapeByCountry/main/Countries/Hong_Kong.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/HK.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Hong_Kong.txt",
    "https://raw.githubusercontent.com/alireza786786/Free-V2ray-Configs/main/servers/countries/hong_kong.txt",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/locations/HK",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/HK.txt",
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/HK.txt",
    "https://raw.githubusercontent.com/onlyactions/proxy-scanner/main/subs/by-country/HK.txt",
    "https://raw.githubusercontent.com/Idolvpn/Automate-V2ray-Config-Collector/main/configs/country_HK.txt",
    "https://raw.githubusercontent.com/R3ZARAHIMI/tg-v2ray-configs-every2h/main/regions/conf-HK.txt",
    "https://raw.githubusercontent.com/Mokafela/Config-Finder/master/split/sub-HK.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/country_proxies/HK.txt",

    # ── [2] Dedicated Singapore (SG) & Southeast Asia Feeds ───────────────────
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/SG.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/SG/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/SG.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Singapore.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayScrapeByCountry/main/Countries/Singapore.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Singapore.txt",
    "https://raw.githubusercontent.com/alireza786786/Free-V2ray-Configs/main/servers/countries/singapore.txt",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/locations/SG",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/SG.txt",
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/SG.txt",
    "https://raw.githubusercontent.com/onlyactions/proxy-scanner/main/subs/by-country/SG.txt",
    "https://raw.githubusercontent.com/Idolvpn/Automate-V2ray-Config-Collector/main/configs/country_SG.txt",
    "https://raw.githubusercontent.com/Mokafela/Config-Finder/master/split/sub-SG.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/country_proxies/SG.txt",

    # ── [3] Dedicated Japan (JP) & East Asia Feeds ────────────────────────────
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/JP.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/JP/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/JP.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Japan.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayScrapeByCountry/main/Countries/Japan.txt",
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/JP.txt",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/locations/JP",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/JP.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/country_proxies/JP.txt",

    # ── [4] Dedicated Indonesia (ID) Feeds ────────────────────────────────────
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/ID.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/ID.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Indonesia.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/ID.txt",
    "https://raw.githubusercontent.com/onlyactions/proxy-scanner/main/subs/by-country/ID.txt",
    "https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-country/ID.txt",
    "https://raw.githubusercontent.com/Mokafela/Config-Finder/master/split/sub-ID.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/country_proxies/ID.txt",

    # ── [5] Mega Asian & Global Aggregators (Heavy HK / SG / JP / TW Node Pools) ──
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/yitong2333/proxy-minging/main/v2ray.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/acymz/AutoVPN/main/data/V2.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/ts-sf/fly/main/v2",
    "https://raw.githubusercontent.com/mheidari98/.proxy/main/vless",
    "https://raw.githubusercontent.com/mheidari98/.proxy/main/trojan",
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vless",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/trojan",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vmess",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/kind/vless.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/kind/trojan.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/best.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/vless.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/trojan.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/vless",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/trojan",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/reality",

    # ── [6] Dedicated US & Backup Feeds ───────────────────────────────────────
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/US.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayScrapeByCountry/main/Countries/United_States.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/United_States.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/US/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/US.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/United_States.txt",
    "https://raw.githubusercontent.com/alireza786786/Free-V2ray-Configs/main/servers/countries/united_states.txt",
]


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


def _tag_hints(parsed: List[Dict[str, Any]], url: str):
    """Tags proxy entries with geo-region hints based on source URL and proxy names."""
    u_upper = url.upper()
    is_hk_feed = any(x in u_upper for x in (
        "/HK.TXT", "SUB-HK.TXT", "HONG_KONG.TXT", "HONG-KONG.TXT",
        "COUNTRY/HK", "/HK/", "LOCATIONS/HK", "CONF-HK.TXT", "COUNTRY_HK"
    ))
    is_sg_feed = any(x in u_upper for x in (
        "/SG.TXT", "SUB-SG.TXT", "SINGAPORE.TXT",
        "COUNTRY/SG", "/SG/", "LOCATIONS/SG", "CONF-SG.TXT", "COUNTRY_SG"
    ))
    is_jp_feed = any(x in u_upper for x in (
        "/JP.TXT", "SUB-JP.TXT", "JAPAN.TXT",
        "COUNTRY/JP", "/JP/", "LOCATIONS/JP", "CONF-JP.TXT", "COUNTRY_JP"
    ))
    is_id_feed = any(x in u_upper for x in (
        "/ID.TXT", "SUB-ID.TXT", "INDONESIA.TXT",
        "COUNTRY/ID", "/ID/", "LOCATIONS/ID", "CONF-ID.TXT", "COUNTRY_ID"
    ))
    is_us_feed = any(x in u_upper for x in (
        "/US.TXT", "CONF-US.TXT", "SUB-US.TXT", "UNITED_STATES.TXT",
        "/LOCATIONS/US", "COUNTRY_US.TXT", "UNITED-STATES.TXT",
        "/COUNTRY/US/", "/COUNTRY/US.TXT", "COUNTRY_US", "/US/"
    ))

    for p in parsed:
        if is_hk_feed:
            p["hint_country"] = "HK"
        elif is_sg_feed:
            p["hint_country"] = "SG"
        elif is_jp_feed:
            p["hint_country"] = "JP"
        elif is_id_feed:
            p["hint_country"] = "ID"
        elif is_us_feed:
            p["hint_country"] = "US"
        else:
            # Auto-tag hint from proxy name / remark if present
            n_up = (p.get("name", "") + " " + p.get("server", "")).upper()
            if any(k in n_up for k in (
                "\U0001f1ed\U0001f1f0", "[HK]", "HK-", "-HK", "HK_", "_HK", " HONG KONG", 
                "HONGKONG", "HKG", "HK ", " HK", "香港", "HONG KONG"
            )):
                p["hint_country"] = "HK"
            elif any(k in n_up for k in (
                "\U0001f1f8\U0001f1ec", "[SG]", "SG-", "-SG", "SG_", "_SG", "SINGAPORE", 
                "SIN ", " SG ", "SGP", "新加坡", "狮城"
            )):
                p["hint_country"] = "SG"
            elif any(k in n_up for k in (
                "\U0001f1ef\U0001f1f5", "[JP]", "JP-", "-JP", "JP_", "_JP", "JAPAN", 
                "TOKYO", "OSAKA", "日本", "东京"
            )):
                p["hint_country"] = "JP"
            elif any(k in n_up for k in (
                "\U0001f1ee\U0001f1e9", "[ID]", "ID-", "-ID", "ID_", "_ID", "INDONESIA", 
                "JAKARTA", " ID "
            )):
                p["hint_country"] = "ID"
            elif any(k in n_up for k in (
                "\U0001f1fa\U0001f1f8", "[US]", "US-", "-US", "US_", "_US", " US ", 
                "UNITED STATES", "USA", "AMERICA", "US|", "|US", "(US)"
            )):
                p["hint_country"] = "US"


async def fetch_source(session: aiohttp.ClientSession, url: str) -> List[Dict[str, Any]]:
    """Fetch one subscription URL and parse all proxy configs from it."""
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15), ssl=False) as resp:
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
                with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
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
    Returns all parsed proxies (deduped by server:port:uuid).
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
    for i, res in enumerate(results_list):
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
        print(f"Scraping from {len(get_all_sources())} subscription sources...")
        proxies = await scrape_all()
        by_type = {}
        us_hints = 0
        direct_tcp = 0
        for p in proxies:
            t = p.get("type", "?")
            by_type[t] = by_type.get(t, 0) + 1
            if p.get("hint_country") == "US":
                us_hints += 1
            if p.get("transport") != "ws":
                direct_tcp += 1

        print(f"Total Unique Proxies Scraped: {len(proxies)}")
        print(f"US Priority Hint Nodes      : {us_hints}")
        print(f"Direct TCP / Non-WS Nodes   : {direct_tcp}")
        print("By Protocol:")
        for t, c in sorted(by_type.items()):
            print(f"  {t}: {c}")

    asyncio.run(test())
