#!/usr/bin/env python3
"""ipcheck: who is the IP hitting my server, a real crawler, a research scanner or an attacker?

Verifies crawlers the way their operators document it (forward-confirmed reverse DNS and
published IP lists), checks free reputation sources, DNS, passive port data and server logs,
then gives one verdict with the evidence. Passive by default: only --scan touches the target.
"""

import argparse
import concurrent.futures as cf
import datetime as dt
import gzip
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import traceback
import unicodedata
import urllib.parse
import urllib.request
from collections import Counter

from routecheck import (
    ICON,
    as_names,
    bgp_info,
    geo_text,
    geoip,
    http_json,
    ip_owners,
    majority_country,
    org,
    rdap,
    route_health,
)

# name -> (url, kind, operator); all use {"prefixes": [{"ipv4Prefix": ...}]}
OFFICIAL_LISTS = {
    "Googlebot": ("https://developers.google.com/static/search/apis/ipranges/googlebot.json", "crawler", "Google"),
    "Google special crawlers": (
        "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json",
        "crawler",
        "Google",
    ),
    "Google user-triggered fetchers": (
        "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json",
        "fetcher",
        "Google",
    ),
    "Bingbot": ("https://www.bing.com/toolbox/bingbot.json", "crawler", "Bing"),
    "Applebot": ("https://search.developer.apple.com/applebot.json", "crawler", "Apple"),
    "DuckDuckBot": ("https://duckduckgo.com/duckduckbot.json", "crawler", "DuckDuckGo"),
    "GPTBot": ("https://openai.com/gptbot.json", "ai", "OpenAI"),
    "OAI-SearchBot": ("https://openai.com/searchbot.json", "ai", "OpenAI"),
    "ChatGPT-User": ("https://openai.com/chatgpt-user.json", "fetcher", "OpenAI"),
    "ClaudeBot": ("https://claude.com/crawling/bots.json", "ai", "Anthropic"),
    "PerplexityBot": ("https://www.perplexity.com/perplexitybot.json", "ai", "Perplexity"),
    "CCBot": ("https://index.commoncrawl.org/ccbot.json", "ai", "Common Crawl"),
    "AhrefsBot": ("https://api.ahrefs.com/v3/public/crawler-ip-ranges", "crawler", "Ahrefs"),
}

# reverse DNS suffix -> (name, kind, operator); valid only when the forward lookup confirms it.
# googleusercontent.com and yandexcloud.net are left out on purpose: any cloud customer gets those.
KNOWN_DOMAINS = {
    "googlebot.com": ("Googlebot", "crawler", "Google"),
    "google.com": ("Google", "crawler", "Google"),
    "search.msn.com": ("Bingbot", "crawler", "Bing"),
    "yandex.ru": ("YandexBot", "crawler", "Yandex"),
    "yandex.net": ("YandexBot", "crawler", "Yandex"),
    "yandex.com": ("YandexBot", "crawler", "Yandex"),
    "baidu.com": ("Baiduspider", "crawler", "Baidu"),
    "baidu.jp": ("Baiduspider", "crawler", "Baidu"),
    "applebot.apple.com": ("Applebot", "crawler", "Apple"),
    "petalsearch.com": ("PetalBot", "crawler", "Huawei"),
    "aspiegel.com": ("PetalBot", "crawler", "Huawei"),
    "seznam.cz": ("SeznamBot", "crawler", "Seznam"),
    "sogou.com": ("Sogou", "crawler", "Sogou"),
    "go.mail.ru": ("Mail.RU_Bot", "crawler", "Mail.ru"),
    "ahrefs.com": ("AhrefsBot", "crawler", "Ahrefs"),
    "ahrefs.net": ("AhrefsBot", "crawler", "Ahrefs"),
    "semrush.com": ("SemrushBot", "crawler", "Semrush"),
    "uptimerobot.com": ("UptimeRobot", "monitor", "UptimeRobot"),
    "pingdom.com": ("Pingdom", "monitor", "Pingdom"),
    "statuscake.com": ("StatusCake", "monitor", "StatusCake"),
    "shodan.io": ("Shodan", "scanner", "Shodan"),
    "censys-scanner.com": ("Censys", "scanner", "Censys"),
    "shadowserver.org": ("Shadowserver", "scanner", "Shadowserver"),
    "stretchoid.com": ("Stretchoid", "scanner", "Stretchoid"),
    "binaryedge.ninja": ("BinaryEdge", "scanner", "BinaryEdge"),
    "internet-measurement.com": ("Driftnet", "scanner", "Driftnet"),
    "internettl.org": ("InterneTTL", "scanner", "InterneTTL"),
    "onyphe.net": ("Onyphe", "scanner", "Onyphe"),
    "leakix.net": ("LeakIX", "scanner", "LeakIX"),
    "modat.io": ("Modat", "scanner", "Modat"),
    "hadrian.io": ("Hadrian", "scanner", "Hadrian"),
    "alphastrike.io": ("AlphaStrike", "scanner", "AlphaStrike"),
}

# User-Agent claim -> operator that must be verified for the claim to be true
UA_CLAIMS = {
    r"googlebot|google-inspectiontool|adsbot-google|mediapartners-google|storebot-google": "Google",
    r"bingbot|bingpreview|msnbot": "Bing",
    r"yandex(bot|images|mobilebot|metrika|direct)": "Yandex",
    r"baiduspider": "Baidu",
    r"applebot": "Apple",
    r"duckduckbot": "DuckDuckGo",
    r"gptbot|oai-searchbot|chatgpt-user": "OpenAI",
    r"claudebot|claude-user|claude-searchbot": "Anthropic",
    r"perplexitybot": "Perplexity",
    r"ccbot": "Common Crawl",
    r"ahrefsbot": "Ahrefs",
    r"semrushbot": "Semrush",
    r"petalbot": "Huawei",
}

ATTACK_PATTERNS = {
    "поиск секретов": r"/\.(env|git|aws|ssh|svn|htpasswd|ds_store)([/.?]|$)|wp-config|\.(sql|bak|old)(\?|$)",
    "поиск бэкапов": r"/backups?(\.(zip|tar|gz|sql))?/?(\?|$)",
    "вход в WordPress": r"wp-login|xmlrpc\.php",
    "поиск админок": r"phpmyadmin|/pma(/|$)|/adminer(\.php|/|$)|/manager/html|/actuator(/|$)|/_profiler|/telescope/",
    "эксплойты": r"/cgi-bin/|vendor/phpunit|eval-stdin|/boaform|/hnap1|/gponform|/bin/sh|/etc/passwd|/proc/self|\.\./",
    "инъекции": r"union[\s+]+select|<script|sleep\(\d|' *or *1=1|\$\{jndi",
}
# real pages on many sites: they count only when the site answered that nothing is there
SOFT_KINDS = {"вход в WordPress", "поиск бэкапов"}
LOGIN_POSTS_LIMIT = 10  # successful-looking POSTs to a login form before it counts as password guessing

# Spamhaus ZEN return codes, https://www.spamhaus.org/zen/
ZEN_CODES = {
    "127.0.0.2": ("SBL, источник спама", 3),
    "127.0.0.3": ("CSS, источник спама", 2),
    "127.0.0.4": ("XBL, заражённое устройство или бот", 3),
    "127.0.0.5": ("XBL, заражённое устройство или бот", 3),
    "127.0.0.6": ("XBL, заражённое устройство или бот", 3),
    "127.0.0.7": ("XBL, заражённое устройство или бот", 3),
    "127.0.0.9": ("DROP, сеть под контролем преступников", 4),
    "127.0.0.10": ("PBL, обычный домашний или динамический адрес (это не плохо)", 0),
    "127.0.0.11": ("PBL, обычный домашний или динамический адрес (это не плохо)", 0),
}
DNSBLS = {
    "zen.spamhaus.org": "Spamhaus",
    "dnsbl.dronebl.org": "DroneBL",
    "bl.blocklist.de": "blocklist.de DNSBL",
    "b.barracudacentral.org": "Barracuda",
    "bl.spamcop.net": "SpamCop",
}
DNSBL_WEIGHT = {"DroneBL": 2, "blocklist.de DNSBL": 2}  # the rest list spam senders, weaker for web attacks

FEED_NAMES = {
    "tor": "Tor",
    "feodo": "Feodo Tracker",
    "drop": "Spamhaus DROP",
    "asndrop": "Spamhaus ASN-DROP",
    "ipsum": "IPsum",
    "cins": "CINS Army",
    "et": "Emerging Threats",
    "firehol": "FireHOL level 1",
}
FEEDS = {
    "tor": "https://check.torproject.org/torbulkexitlist",
    "ipsum": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    "firehol": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "drop": "https://www.spamhaus.org/drop/drop_v4.json",
    "asndrop": "https://www.spamhaus.org/drop/asndrop.json",
    "cins": "https://cinsscore.com/list/ci-badguys.txt",
    "et": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
}

SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1080, 1433, 3128, 3306, 3389]
SCAN_PORTS += [5060, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017]
PROXY_PORTS = {1080, 3128, 8888}
RISKY_PORTS = {
    23: "Telnet",
    445: "SMB",
    3389: "RDP",
    5900: "VNC",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

EXIT_ERROR = 3

KIND_TEXT = {
    "crawler": "поисковый или SEO-робот",
    "ai": "робот для обучения или поиска ИИ",
    "fetcher": "сервис, открывающий страницу по запросу человека",
    "monitor": "сервис мониторинга",
}


# ---------- fetching ----------


def http_text(url: str, timeout: float = 20) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "routecheck/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


def json_or_none(url: str) -> dict | None:
    """JSON, or None when the service simply has no record of this IP (HTTP 404)."""
    try:
        return http_json(url)
    except RuntimeError as e:
        if "HTTP 404" in str(e):
            return None
        raise


def clean_ip(value: str) -> str | None:
    """Canonical address, or None for anything else in a log's first column (hostnames, "-", scope ids)."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if getattr(addr, "scope_id", None):
        return None
    return str(getattr(addr, "ipv4_mapped", None) or addr)


def parse_networks(text: str) -> list:
    nets = []
    for raw in text.splitlines():
        try:
            line = raw.strip()
            if line.startswith("{"):
                line = json.loads(line).get("cidr", "")
            line = line.split("#")[0].split(";")[0].strip()
            if line:
                nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            continue  # one broken line must not cost the whole feed
    if not nets:
        raise ValueError("в списке нет ни одной записи")
    return nets


def parse_ipsum(text: str) -> dict[str, int]:
    rows = (line.split() for line in text.splitlines() if line and not line.startswith("#"))
    found = {r[0]: int(r[1]) for r in rows if len(r) == 2 and r[1].isdigit()}
    if not found:
        raise ValueError("в списке нет ни одной записи")
    return found


def parse_asndrop(text: str) -> set[int]:
    found = set()
    for line in text.splitlines():
        try:
            found.add(json.loads(line)["asn"])
        except (ValueError, KeyError, TypeError):
            continue
    if not found:
        raise ValueError("в списке нет ни одной записи")
    return found


def parse_prefixes(d: dict) -> list:
    keys = ("ipv4Prefix", "ipv6Prefix")
    nets = [ipaddress.ip_network(p[k], strict=False) for p in d.get("prefixes", []) for k in keys if k in p]
    if not nets:
        raise ValueError("в списке нет ни одной записи")
    return nets


def in_nets(ip: str, nets: list) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr.version == n.version and addr in n for n in nets)


def load_lists() -> tuple[dict, dict, dict[str, str]]:
    """Download threat feeds and official crawler lists once per run: (feeds, official, errors)."""
    parsers = {"ipsum": parse_ipsum, "asndrop": parse_asndrop, "firehol": parse_networks, "drop": parse_networks}
    feeds, official, errors = {}, {}, {}

    def feed(name: str):
        return parsers.get(name, parse_networks)(http_text(FEEDS[name]))

    with cf.ThreadPoolExecutor(24) as ex:
        jobs = {ex.submit(feed, n): n for n in FEEDS}
        lists = {ex.submit(http_json, url): n for n, (url, _, _) in OFFICIAL_LISTS.items()}
        for fut, name in jobs.items():
            try:
                feeds[name] = fut.result()
            except Exception as e:  # one dead feed must not stop the others
                errors[f"список {name}"] = str(e)[:100]
        for fut, name in lists.items():
            try:
                official[name] = parse_prefixes(fut.result())
            except Exception as e:
                errors[f"список {name}"] = str(e)[:100]
    return feeds, official, errors


# ---------- identity ----------


def dns_absent(e: OSError) -> bool:
    """True when DNS answered "no such name", False for timeouts and server failures."""
    if isinstance(e, socket.herror):
        return e.errno in (1, 4, 11001, 11004)  # HOST_NOT_FOUND, NO_DATA and their Winsock codes
    if isinstance(e, socket.gaierror):
        return e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME))
    return False


def ptr_check(ip: str) -> dict:
    """Reverse DNS plus forward confirmation: anyone can write a PTR, only the domain owner the A record."""
    try:
        ptr = socket.gethostbyaddr(ip)[0].rstrip(".").lower()
    except OSError as e:
        return {"ptr": None, "confirmed": False, "failed": not dns_absent(e)}
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(ptr, None)}
    except OSError as e:
        return {"ptr": ptr, "confirmed": False, "failed": not dns_absent(e)}
    confirmed = ipaddress.ip_address(ip) in {ipaddress.ip_address(a) for a in addrs}
    return {"ptr": ptr, "confirmed": confirmed, "failed": False}


def match_domain(ptr: str | None) -> tuple | None:
    if not ptr:
        return None
    return next((v for k, v in KNOWN_DOMAINS.items() if ptr == k or ptr.endswith("." + k)), None)


def official_match(ip: str, official: dict) -> list[tuple]:
    return [(n, *OFFICIAL_LISTS[n][1:]) for n, nets in official.items() if in_nets(ip, nets)]


def ua_claim(ua: str | None) -> str | None:
    return next((op for rx, op in UA_CLAIMS.items() if ua and re.search(rx, ua, re.I)), None)


def claims_of(ua: str | None, log: dict | None) -> set[str]:
    """Every operator named by --ua or by any User-Agent of this address in the logs."""
    uas = ([ua] if ua else []) + (list(log["uas"]) if log else [])
    return {c for c in map(ua_claim, uas) if c}


def unverifiable(op: str, f: dict) -> bool:
    """Proof for this operator could not be fetched, so "not verified" does not mean "fake"."""
    lists = {n for n, v in OFFICIAL_LISTS.items() if v[2] == op}
    has_domain = any(v[2] == op for v in KNOWN_DOMAINS.values())
    return bool(lists & f.get("failed_lists", set())) or (has_domain and f.get("dns_failed", False))


def registered_domain(host: str) -> str:
    # ponytail: last two labels, wrong for co.uk-style suffixes; a public suffix list would fix it
    return ".".join(host.split(".")[-2:])


def doh(name: str, rtype: str, section: str = "Answer") -> list[str]:
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    d = http_json(f"https://dns.google/resolve?{q}", timeout=10)
    return [a["data"].rstrip(".") for a in d.get(section, [])]


def domain_info(host: str) -> dict:
    """DNS records and age of the domain behind the PTR."""
    domain = registered_domain(host)
    out: dict = {"domain": domain}
    for rtype in ("A", "MX", "NS", "TXT"):
        out[rtype] = doh(domain, rtype)[:6]
    d = http_json(f"https://rdap.org/domain/{domain}")
    out["registered"] = next(
        (e["eventDate"][:10] for e in d.get("events", []) if e["eventAction"] == "registration"), None
    )
    return out


def reverse_zone_owner(ip: str) -> str | None:
    """SOA of the reverse zone: whoever really runs the block, even when whois names a reseller."""
    addr = ipaddress.ip_address(ip)
    zone = ".".join(addr.reverse_pointer.split(".")[1:]) if addr.version == 4 else addr.reverse_pointer
    soa = doh(zone, "SOA") or doh(zone, "SOA", "Authority")
    return soa[0].split()[0].rstrip(".") if soa else None


def as_info(asn: int) -> dict:
    out: dict = {"type": None, "website": None, "registered": None}
    rows = http_json(f"https://www.peeringdb.com/api/net?asn={asn}").get("data", [])
    if rows:
        out["type"], out["website"] = rows[0].get("info_type"), rows[0].get("website")
    d = http_json(f"https://rdap.org/autnum/{asn}")
    out["registered"] = next(
        (e["eventDate"][:10] for e in d.get("events", []) if e["eventAction"] == "registration"), None
    )
    return out


def passive_dns(ip: str) -> list[dict]:
    rows = http_json(f"https://api.mnemonic.no/pdns/v3/{ip}").get("data", [])
    return [
        {
            "name": r["query"],
            "last": dt.datetime.fromtimestamp(r["lastSeenTimestamp"] / 1000, dt.timezone.utc).date().isoformat(),
        }
        for r in rows
    ]


def reverse_ip(ip: str) -> list[str]:
    text = http_text(f"https://api.hackertarget.com/reverseiplookup/?q={ip}")
    if "." not in text.split("\n")[0] or text.startswith(("error", "API count")):
        return []
    return text.split()


# ---------- reputation ----------


def dnsbl(ip: str) -> dict[str, list[str] | None]:
    """Zone name -> return codes, None when DNS did not answer. IPv4 only."""
    addr = ipaddress.ip_address(ip)
    if addr.version != 4:
        return {}
    rev = ".".join(reversed(ip.split(".")))

    def one(zone: str) -> tuple[str, list[str] | None]:
        try:
            return DNSBLS[zone], sorted({a[4][0] for a in socket.getaddrinfo(f"{rev}.{zone}", None, socket.AF_INET)})
        except OSError as e:
            return DNSBLS[zone], [] if dns_absent(e) else None

    with cf.ThreadPoolExecutor(len(DNSBLS)) as ex:
        return dict(ex.map(one, DNSBLS))


def blocklist_de(ip: str) -> dict:
    m = re.search(r"attacks: (\d+).*?reports: (\d+)", http_text(f"https://api.blocklist.de/api.php?ip={ip}"), re.S)
    if not m:
        raise ValueError("неожиданный ответ")
    return {"attacks": int(m[1]), "reports": int(m[2])}


def stopforumspam(ip: str) -> dict:
    d = http_json(f"https://api.stopforumspam.org/api?ip={ip}&json")
    if d.get("success") != 1:
        raise ValueError(str(d.get("error", "неожиданный ответ")))
    return d


def otx(ip: str) -> int:
    family = "IPv6" if ":" in ip else "IPv4"
    d = http_json(f"https://otx.alienvault.com/api/v1/indicators/{family}/{ip}/general", timeout=25)
    return d.get("pulse_info", {}).get("count", 0)


def abuseipdb(ip: str, key: str) -> dict:
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
    req = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)["data"]


def feed_hits(ip: str, asn: int | None, feeds: dict) -> dict:
    """Hit per feed; None means the feed did not load, which is not the same as clean."""

    def net(name: str) -> bool | None:
        return in_nets(ip, feeds[name]) if name in feeds else None

    return {
        **{name: net(name) for name in ("tor", "firehol", "drop", "cins", "et", "feodo")},
        "ipsum": feeds["ipsum"].get(ip, 0) if "ipsum" in feeds else None,
        "asndrop": asn in feeds["asndrop"] if "asndrop" in feeds else None,
    }


# ---------- active scan (only with --scan) ----------


def tls_names(der: bytes) -> list[str]:
    # ponytail: regex over the DER, the stdlib has no public certificate parser; a real parser needs a dependency
    names = re.findall(rb"(?<![/\w.-])(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", der.lower())
    return sorted({n.decode() for n in names})[:10]


def probe_port(ip: str, port: int, timeout: float = 2.5) -> dict | None:
    try:
        sock = socket.create_connection((ip, port), timeout)
    except OSError:
        return None
    out: dict = {"port": port}
    try:
        with sock:
            sock.settimeout(timeout)
            if port in (443, 8443):
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                with ctx.wrap_socket(sock) as tls:
                    out["tls"] = tls_names(tls.getpeercert(binary_form=True) or b"")
            elif port in (80, 8000, 8080):
                sock.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: routecheck\r\n\r\n".encode())
                head = sock.recv(4096).decode("utf-8", "replace")
                server = re.search(r"^server: *(.+?)\r?$", head, re.I | re.M)
                title = re.search(r"<title[^>]*>(.{1,120}?)</title>", head, re.I | re.S)
                out["banner"] = " · ".join(m[1].strip() for m in (server, title) if m)
            else:
                out["banner"] = sock.recv(200).decode("utf-8", "replace").strip()[:100]
    except OSError:
        pass  # the port is open, it just did not talk
    return out


def scan(ip: str) -> list[dict]:
    with cf.ThreadPoolExecutor(16) as ex:
        return [r for r in ex.map(lambda p: probe_port(ip, p), SCAN_PORTS) if r]


# ---------- server logs ----------

QUOTED = r'"((?:[^"\\]|\\.)*)"'  # Apache writes a quote inside a field as \"
LOG_LINE = re.compile(rf"^(\S+) \S+ .*? \[([^\]]+)\] {QUOTED} (\d{{3}}) \S+(?: {QUOTED} {QUOTED})?")


def parse_log_line(line: str) -> dict | None:
    m = LOG_LINE.match(line)
    if not m:
        return None
    ip, when, request, status, _, ua = m.groups()
    parts = request.split()
    if len(parts) >= 2 and parts[-1].startswith("HTTP/"):
        method, path = parts[0], " ".join(parts[1:-1])
    elif len(parts) >= 2:
        method, path = parts[0], parts[1]
    else:
        method, path = "", request
    return {"ip": ip, "when": when, "method": method, "path": path, "status": int(status), "ua": ua or ""}


def attack_kind(path: str, status: int = 404) -> str | None:
    decoded = urllib.parse.unquote_plus(path).lower()
    kind = next((label for label, rx in ATTACK_PATTERNS.items() if re.search(rx, decoded)), None)
    return None if kind in SOFT_KINDS and status < 400 else kind


def new_stats() -> dict:
    return {
        "requests": 0,
        "first": None,
        "last": None,
        "statuses": Counter(),
        "paths": Counter(),
        "uas": Counter(),
        "attacks": Counter(),
        "attack_paths": Counter(),
        "minutes": Counter(),
        "login_posts": 0,
        "robots": False,
    }


def add_request(s: dict, r: dict) -> None:
    s["requests"] += 1
    s["first"] = s["first"] or r["when"]
    s["last"] = r["when"]
    s["statuses"][r["status"] // 100] += 1
    s["paths"][r["path"]] += 1
    s["uas"][r["ua"]] += 1
    s["minutes"][r["when"][:17]] += 1  # 07/Nov/2026:18:21
    s["robots"] = s["robots"] or r["path"].startswith("/robots.txt")
    if kind := attack_kind(r["path"], r["status"]):
        s["attacks"][kind] += 1
        s["attack_paths"][r["path"]] += 1
    elif r["method"] == "POST" and re.search(ATTACK_PATTERNS["вход в WordPress"], r["path"], re.I):
        s["login_posts"] += 1
        if s["login_posts"] >= LOGIN_POSTS_LIMIT:
            s["attacks"]["подбор пароля"] = s["login_posts"]
            s["attack_paths"][r["path"]] += 1


def read_logs(paths: list[str]) -> tuple[dict[str, dict], int]:
    """Per-IP request stats from combined-format access logs (.gz is fine) and the unparsed line count."""
    stats: dict[str, dict] = {}
    skipped = 0
    for path in paths:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                r = parse_log_line(line)
                ip = clean_ip(r["ip"]) if r else None
                if ip:
                    add_request(stats.setdefault(ip, new_stats()), r)
                else:
                    skipped += 1
    return stats, skipped


# ---------- evidence ----------


def signal(src: str, status: str, text: str, weight: int = 0) -> dict:
    """status: ok, bad, info or err; weight counts towards the attacker score."""
    return {"src": src, "status": status, "text": text, "weight": weight}


def greynoise_signal(g: dict | None) -> dict:
    if not g:
        return signal("GreyNoise", "ok", "не замечен в массовом сканировании интернета")
    name = g.get("name") if g.get("name") not in (None, "unknown") else None
    who = f" ({name})" if name else ""
    if g.get("classification") == "malicious":
        return signal("GreyNoise", "bad", f"вредоносный: атакует датчики по всему интернету{who}", 3)
    if g.get("riot"):
        return signal("GreyNoise", "ok", f"обычный сервис компании{who}")
    if g.get("classification") == "benign":
        return signal("GreyNoise", "ok", f"безопасный, известный сервис{who}")
    return signal("GreyNoise", "bad", f"сканирует интернет, намерения неясны{who}", 1)


def dnsbl_signals(hits: dict[str, list[str] | None]) -> list[dict]:
    out = []
    for name, codes in hits.items():
        if codes is None:
            out.append(signal(name, "err", "DNS не ответил"))
        elif any(not c.startswith("127.") for c in codes):
            out.append(signal(name, "err", "странный ответ: похоже, ваш DNS подменяет несуществующие имена"))
        elif any(c.startswith("127.255.255.") for c in codes):
            out.append(signal(name, "err", "отказал вашему DNS-серверу: нужен свой резолвер, а не публичный"))
        elif not codes:
            out.append(signal(name, "ok", "не найден"))
        elif name == "Spamhaus":
            known = [ZEN_CODES.get(c, (f"код {c}", 1)) for c in codes]
            weight = max(w for _, w in known)
            text = "; ".join(dict.fromkeys(t for t, _ in known))
            out.append(signal(name, "bad" if weight else "info", text, weight))
        else:
            out.append(signal(name, "bad", "найден в чёрном списке", DNSBL_WEIGHT.get(name, 1)))
    return out


def signals(f: dict) -> list[dict]:
    """Every check as one line of evidence, used both by the verdict and by the report."""
    s, err = [], f["errors"]

    def failed(key: str, src: str) -> bool:
        if key in err:
            s.append(signal(src, "err", f"не удалось проверить: {err[key][:70]}"))
        return key in err

    if not failed("greynoise", "GreyNoise"):
        s.append(greynoise_signal(f.get("greynoise")))
    if not failed("internetdb", "Shodan"):
        db = f.get("internetdb") or {}
        tags, vulns = set(db.get("tags", [])), db.get("vulns", [])
        if tags & {"malware", "compromised", "c2"}:
            s.append(signal("Shodan", "bad", f"отмечен как {', '.join(sorted(tags))}", 3))
        elif "scanner" in tags:
            s.append(signal("Shodan", "bad", "отмечен как сканер", 1))
        elif vulns:
            s.append(
                signal("Shodan", "bad", f"на самом адресе {len(vulns)} уязвимостей: возможно, взломанный сервер", 1)
            )
        else:
            s.append(signal("Shodan", "ok", "дурных меток нет"))
    if not failed("blocklist_de", "blocklist.de"):
        b = f.get("blocklist_de") or {"attacks": 0, "reports": 0}
        if b["attacks"]:
            s.append(signal("blocklist.de", "bad", f"атак: {b['attacks']}, жалоб: {b['reports']}", 3))
        else:
            s.append(signal("blocklist.de", "ok", "атак не зафиксировано"))
    if "abuseipdb" in f or "abuseipdb" in err:
        if not failed("abuseipdb", "AbuseIPDB"):
            a = f["abuseipdb"]
            score, reports = a.get("abuseConfidenceScore", 0), a.get("totalReports", 0)
            weight = 4 if score >= 75 else 2 if score >= 25 else 0
            status = "bad" if weight else "ok"
            s.append(signal("AbuseIPDB", status, f"риск {score}%, жалоб за 90 дней: {reports}", weight))
    if not failed("sfs", "StopForumSpam"):
        appears = (f.get("sfs") or {}).get("ip", {}).get("appears", 0)
        s.append(
            signal("StopForumSpam", "bad", "замечен в спаме на форумах", 1)
            if appears
            else signal("StopForumSpam", "ok", "не найден")
        )
    if not failed("otx", "AlienVault OTX"):
        n = f.get("otx") or 0
        # no weight: the feed is noisy, the real Googlebot sits in 50 of its reports
        s.append(
            signal("AlienVault OTX", "info", f"упомянут в {n} отчётах: источник шумный, сам по себе ничего не значит")
            if n
            else signal("AlienVault OTX", "ok", "в отчётах об угрозах нет")
        )
    if not failed("dnsbl", "DNSBL"):
        s += dnsbl_signals(f.get("dnsbl") or {})

    h = f["feeds"]
    if ":" in f["ip"]:
        s.append(signal("Списки угроз", "info", "почти все только для IPv4: для этого адреса проверка неполная"))
    else:
        for key, src in FEED_NAMES.items():
            if h[key] is None:
                s.append(signal(src, "err", "список не загрузился"))
    if h["feodo"]:
        s.append(signal("Feodo Tracker", "bad", "управляющий сервер ботнета", 4))
    if h["drop"]:
        s.append(signal("Spamhaus DROP", "bad", "сеть под контролем преступников", 3))
    if h["asndrop"]:
        s.append(signal("Spamhaus ASN-DROP", "bad", "вся автономная система в чёрном списке", 3))
    if h["ipsum"]:
        s.append(signal("IPsum", "bad", f"чёрных списков с этим адресом: {h['ipsum']}", 3 if h["ipsum"] >= 3 else 1))
    elif h["ipsum"] == 0 and ":" not in f["ip"]:
        s.append(signal("IPsum", "ok", "ни в одном из агрегируемых чёрных списков"))
    if h["cins"]:
        s.append(signal("CINS Army", "bad", "замечен в атаках на датчики", 2))
    if h["et"]:
        s.append(signal("Emerging Threats", "bad", "взломанный хост", 2))
    if h["firehol"]:
        s.append(signal("FireHOL level 1", "bad", "в базовом чёрном списке", 2))
    if h["tor"]:
        s.append(signal("Tor", "info", "выходной узел Tor: за ним могут быть разные люди"))

    if not failed("flags", "ip-api"):
        flags = f.get("flags") or {}
        if flags.get("proxy"):
            s.append(signal("ip-api", "bad", "адрес работает как прокси или VPN", 1))
        if flags.get("mobile"):
            s.append(signal("ip-api", "info", "мобильный оператор: адрес делят многие абоненты"))
        elif flags.get("hosting") and not f["verified"]:
            s.append(signal("ip-api", "bad", "сервер в дата-центре, а не компьютер обычного посетителя", 1))

    for p in f.get("scan") or []:
        if p["port"] in PROXY_PORTS:
            s.append(signal("скан портов", "bad", f"открыт порт прокси {p['port']}", 1))
        elif p["port"] in RISKY_PORTS:
            s.append(signal("скан портов", "info", f"открыт {RISKY_PORTS[p['port']]}: такие серверы часто взламывают"))
    s += log_signals(f.get("log"))
    return s


def log_signals(log: dict | None) -> list[dict]:
    if not log:
        return []
    out, total = [], log["requests"]
    if log["attacks"]:
        kinds = ", ".join(f"{k} ({n})" for k, n in log["attacks"].most_common())
        hits = sum(log["attacks"].values())
        out.append(
            signal("логи", "bad", f"атакующие запросы: {kinds}", 5 if hits >= 3 or len(log["attacks"]) >= 2 else 3)
        )
    errors = log["statuses"][4]
    if total >= 20 and errors / total >= 0.7:
        out.append(
            signal("логи", "bad", f"{errors * 100 // total}% запросов получили ошибку 4xx: похоже на перебор", 2)
        )
    peak = max(log["minutes"].values(), default=0)
    if peak >= 300:
        out.append(signal("логи", "bad", f"пик {peak} запросов в минуту", 1))
    return out


def score(sigs: list[dict]) -> int:
    """Attacker score; a source family counts once (blocklist.de answers through its API and its DNSBL)."""
    best: dict[str, int] = {}
    for x in sigs:
        family = x["src"].split()[0]
        best[family] = max(best.get(family, 0), x["weight"])
    return sum(best.values())


def judge(f: dict, sigs: list[dict]) -> dict:
    """One verdict. Proven identity beats lists, which misfire on shared addresses; only your own logs beat it."""
    total = score(sigs)

    def verdict(key: str, status: str, title: str, confidence: str) -> dict:
        return {"key": key, "status": status, "title": title, "confidence": confidence, "score": total}

    verified, scanner, claims = f["verified"], f["scanner"], f["claims"]
    ops = {v[2] for v in verified}
    log = f.get("log")
    attacked = bool(log and log["attacks"])
    g = f.get("greynoise") or {}
    gname = g.get("name") if g.get("name") not in (None, "unknown") else None
    high = "высокая"

    if claims and not claims & ops:
        names = ", ".join(sorted(claims))
        if any(unverifiable(c, f) for c in claims):
            title = f"Проверить не удалось: представляется как {names}, а источник подтверждения не ответил"
            return verdict("unverified", "warn", title, "низкая")
        return verdict(
            "fake", "fail", f"Поддельный робот: представляется как {names}, но адрес ему не принадлежит", high
        )
    if verified:
        name, kind, op = verified[0]
        return verdict(kind, "ok", f"Настоящий {name} ({op}): {KIND_TEXT[kind]}", high)
    tor = f["feeds"]["tor"]
    if tor and not attacked:
        # every list flags exit nodes for what their other users did, so only your own logs can convict this one
        return verdict("tor", "warn", "Выходной узел Tor: кто за ним, узнать нельзя", high)
    if g.get("riot") and not attacked:
        return verdict("service", "ok", f"Обычный сервис компании {gname or ''}".strip(), "средняя")
    if not attacked and (scanner or (g.get("classification") == "benign" and g.get("noise") and gname)):
        who = scanner[0] if scanner else gname
        return verdict(
            "scanner", "info", f"Исследовательский сканер {who}: обходит весь интернет, а не вас лично", high
        )
    if total >= 5:
        if tor is None and not attacked:
            title = "Подозрительный адрес: список Tor не загрузился, это может быть выходной узел"
            return verdict("suspicious", "warn", title, "средняя")
        return verdict("malicious", "fail", "Вредоносный бот", high if total >= 8 else "средняя")
    if total >= 2:
        return verdict("suspicious", "warn", "Подозрительный адрес", "средняя")
    return verdict("unknown", "info", "Плохого не найдено, но и подтверждения личности нет", "низкая")


def advice(v: dict, f: dict) -> list[str]:
    ip, key = f["ip"], v["key"]
    block = [
        f"Блокировка: sudo ufw deny from {ip}",
        f"В nginx: deny {ip};",
    ]
    abuse = (f.get("rdap") or {}).get("abuse") or []
    report = [f"Жалоба владельцу сети: {', '.join(abuse)}"] if abuse else []
    if key in ("crawler", "ai", "fetcher", "monitor"):
        out = ["Блокировать адрес не нужно: это настоящий сервис, а адреса у него меняются."]
        if key == "crawler":
            out.append("Если нагрузка мешает, отвечайте 429 или 503: поисковые роботы от этого сбавляют частоту.")
        if key == "ai":
            name = f["verified"][0][0]
            out.append(f"Не хотите отдавать сайт ИИ: в robots.txt добавьте User-agent: {name} и Disallow: /")
        if f.get("log") and f["log"]["attacks"]:
            out.append(
                "Адреса-ловушки в логах робот мог взять из чужих ссылок на ваш сайт: это не атака с его стороны."
            )
        return out
    if key in ("fake", "malicious"):
        return block + report + ["Если адреса меняются, поставьте fail2ban и ограничение частоты запросов."]
    if key == "scanner":
        return ["Опасности нет, но пользы тоже. Блокировка ничего не сломает:"] + block
    if key == "tor":
        return [
            "Если на сайте нет нужды в анонимных посетителях, закройте Tor целиком: список на check.torproject.org."
        ]
    if key == "suspicious":
        return [
            "Посмотрите, что он делает: --log /var/log/nginx/access.log.",
            "Пока ограничьте частоту, а не блокируйте.",
        ]
    if key == "service":
        return ["Блокировать, скорее всего, не нужно: сверьте запросы в логах."]
    if key == "unverified":
        return ["Не блокируйте сразу: настоящий робот мог попасть сюда из-за сбоя проверки. Повторите её позже."]
    return [
        "Отсутствие в чёрных списках не доказывает безопасность: боты работают и с чистых адресов.",
        "Решает поведение: запустите с --log /var/log/nginx/access.log или укажите --ua.",
    ]


# ---------- collection ----------


def collect(ip: str, lists: tuple, ua: str | None, log: dict | None, active: bool) -> dict:
    feeds, official, list_errors = lists
    tasks = {
        "ptr": lambda: ptr_check(ip),
        "bgp": lambda: bgp_info(ip),
        "rdap": lambda: rdap(ip),
        "geo": lambda: geoip(ip),
        "greynoise": lambda: json_or_none(f"https://api.greynoise.io/v3/community/{ip}"),
        "internetdb": lambda: json_or_none(f"https://internetdb.shodan.io/{ip}"),
        "flags": lambda: http_json(f"http://ip-api.com/json/{ip}?fields=proxy,hosting,mobile"),
        "company": lambda: http_json(f"https://api.ipapi.is/?q={ip}"),
        "sfs": lambda: stopforumspam(ip),
        "blocklist_de": lambda: blocklist_de(ip),
        "otx": lambda: otx(ip),
        "dnsbl": lambda: dnsbl(ip),
        "pdns": lambda: passive_dns(ip),
        "reverse_ip": lambda: reverse_ip(ip),
        "zone_owner": lambda: reverse_zone_owner(ip),
    }
    if key := os.environ.get("ABUSEIPDB_KEY"):
        tasks["abuseipdb"] = lambda: abuseipdb(ip, key)
    if active:
        tasks["scan"] = lambda: scan(ip)
    f: dict = {"ip": ip, "ua": ua, "log": log, "errors": dict(list_errors)}

    def run(jobs: dict) -> None:
        with cf.ThreadPoolExecutor(len(jobs)) as ex:
            futures = {name: ex.submit(fn) for name, fn in jobs.items()}
            for name, fut in futures.items():
                try:
                    f[name] = fut.result()
                except Exception as e:  # one failed source must not hide the others
                    f["errors"][name] = str(e) or type(e).__name__

    run(tasks)
    origins = (f.get("bgp") or {}).get("origins") or []
    if not origins:
        run({"owner": lambda: ip_owners([ip])})
    f["asn"] = origins[0] if origins else (f.get("owner") or {}).get(ip)
    ptr = (f.get("ptr") or {}).get("ptr")
    second = {}
    if f["asn"]:
        second["as_info"] = lambda: as_info(f["asn"])
        second["as_names"] = lambda: as_names({f["asn"]})
    if ptr:
        second["domain"] = lambda: domain_info(ptr)
    if second:
        run(second)

    identity = f.get("ptr") or {}
    domain = match_domain(identity.get("ptr")) if identity.get("confirmed") else None
    found = official_match(ip, official)
    both = found + ([domain] if domain and domain[1] != "scanner" else [])
    f["verified"] = list({v[2]: v for v in reversed(both)}.values())[::-1]  # one line per operator
    f["scanner"] = [domain[0]] if domain and domain[1] == "scanner" else []
    f["claims"] = claims_of(ua, log)
    f["failed_lists"] = set(OFFICIAL_LISTS) - set(official)
    f["dns_failed"] = identity.get("failed", True)
    f["feeds"] = feed_hits(ip, f["asn"], feeds)
    f["country"] = majority_country(f.get("geo") or {}) or (f.get("rdap") or {}).get("country")
    return f


# ---------- report ----------

MARK = {"ok": "✔", "bad": "✖", "info": "ℹ", "err": "?"}
SIGNAL_KEYS = {"greynoise", "internetdb", "blocklist_de", "abuseipdb", "sfs", "otx", "dnsbl", "flags"}


def safe(text: str) -> str:
    """Logs, DNS, whois and banners are attacker-controlled: drop what could drive the terminal or fake a line."""
    return "".join("\ufffd" if unicodedata.category(c)[0] == "C" or c in "\u2028\u2029" else c for c in text)


def say(text: str = "") -> None:
    """print() for anything that may carry outside data; only leading and trailing newlines survive."""
    body = text.strip("\n")
    lead, tail = len(text) - len(text.lstrip("\n")), len(text) - len(text.rstrip("\n"))
    print("\n" * lead + safe(body) + "\n" * (tail if body else 0))


def network_label(asn: int | None, names: dict[int, str]) -> str:
    return f"{org(asn, names)} (AS{asn})" if asn else "сеть неизвестна"


def print_report(f: dict, v: dict, sigs: list[dict], details: bool) -> None:
    names = f.get("as_names") or {}
    asn = f["asn"]
    say(f"{f['ip']} · {network_label(asn, names)}, {f['country'] or '?'}\n")
    say(f"{ICON[v['status']]} ВЕРДИКТ: {v['title']}")
    say(f"  Уверенность: {v['confidence']}")

    say("\nПОЧЕМУ")
    identity = f.get("ptr") or {}
    for name, _, op in f["verified"]:
        say(f"  ✔ подтверждён как {name} ({op})")
    if identity.get("ptr") and identity["confirmed"]:
        say(f"  ✔ обратный DNS {identity['ptr']} подтверждён прямой записью")
    elif identity.get("ptr"):
        say(f"  ✖ обратный DNS {identity['ptr']} не подтверждён прямой записью: его мог написать кто угодно")
    elif identity.get("failed", True):
        say("  ? обратный DNS не ответил: личность проверить не удалось")
    else:
        say("  ℹ обратной DNS-записи нет: настоящие поисковые роботы её имеют")
    if f["claims"] and not f["claims"] & {x[2] for x in f["verified"]}:
        say(f"  ✖ User-Agent называет {', '.join(sorted(f['claims']))}, но подтверждения этому нет")
    bad = sorted((x for x in sigs if x["status"] == "bad"), key=lambda x: -x["weight"])
    known = f["verified"] or f["scanner"]
    for x in bad:
        say(f"  {'ℹ' if known else '✖'} {x['src']}: {x['text']}")
    if bad and known:
        say("  ℹ Личность подтверждена, а списки на адресах больших сервисов часто ошибаются: им здесь веры меньше")
    failed = [x["src"] for x in sigs if x["status"] == "err"]
    if not bad and not failed:
        say("  ✔ ни один источник репутации не считает адрес опасным")
    if failed:
        say(f"  ? не ответили источники ({len(failed)}): {', '.join(failed)}. Картина неполная")

    say("\nЧТО ДЕЛАТЬ")
    for line in advice(v, f):
        say(f"  {line}")

    say("\nЧТО ЭТО ЗА АДРЕС")
    bgp, reg, info = f.get("bgp") or {}, f.get("rdap") or {}, f.get("as_info") or {}
    prefix = "нет данных" if "bgp" in f["errors"] else bgp.get("prefix") or "не анонсируется"
    say(f"  Сеть:      {network_label(asn, names)}")
    say(f"  Префикс:   {route_health(bgp) if bgp.get('prefix') else prefix}")
    if reg:
        say(f"  Владелец:  {', '.join(x for x in (reg.get('org'), reg.get('name'), reg.get('country')) if x)}")
        say(f"  Жалобы:    {', '.join(reg.get('abuse') or []) or 'не указаны'}")
    if info.get("type") or info.get("registered"):
        say(f"  Тип сети:  {info.get('type') or 'не указан'}, AS зарегистрирована {info.get('registered') or '?'}")
    if f.get("zone_owner"):
        say(f"  Обратная зона: {f['zone_owner']}")
    if f.get("geo"):
        say(f"  Где:       {geo_text(f['geo'])}")
    company = (f.get("company") or {}).get("company")
    if company:
        say(f"  Компания:  {company}")

    say("\nDNS")
    say(f"  PTR: {identity.get('ptr') or 'нет'}")
    d = f.get("domain")
    if d:
        say(f"  Домен {d['domain']}: зарегистрирован {d.get('registered') or '?'}")
        for rtype in ("A", "MX", "NS", "TXT"):
            if d.get(rtype):
                say(f"    {rtype}: {', '.join(x[:70] for x in d[rtype][:3])}")
    pdns = f.get("pdns") or []
    if pdns:
        names_seen = ", ".join(f"{r['name']} ({r['last']})" for r in pdns[:6])
        say(f"  Домены, смотревшие на адрес (passive DNS): {names_seen}")
    hosted = f.get("reverse_ip") or []
    if hosted:
        say(f"  Сайты на адресе сейчас: {len(hosted)}, например {', '.join(hosted[:5])}")

    say("\nОТКРЫТЫЕ ПОРТЫ")
    db = f.get("internetdb") or {}
    if db.get("ports"):
        say(f"  По данным Shodan (адрес не трогали): {', '.join(map(str, db['ports']))}")
        if db.get("cpes"):
            say(f"  Программы: {', '.join(c.split(':', 2)[-1] for c in db['cpes'][:6])}")
        if db.get("vulns"):
            say(f"  Уязвимости: {', '.join(db['vulns'][:8])}")
    else:
        say("  Shodan не видит открытых портов (адрес не трогали)")
    if "scan" in f:
        opened = ", ".join(str(p["port"]) for p in f["scan"]) or "нет"
        say(f"  Активный скан ({len(SCAN_PORTS)} портов), открыты: {opened}")
        for p in f["scan"]:
            extra = p.get("banner") or ", ".join(p.get("tls") or [])
            if extra:
                say(f"    {p['port']}: {extra}")
    else:
        say("  Проверить самому: --scan (адрес увидит ваше подключение)")

    if f.get("log"):
        print_log(f["log"])
    elif f.get("log_note"):
        say("\nПОВЕДЕНИЕ В ЛОГАХ")
        say(f"  {f['log_note']}")

    say("\nВСЕ ПРОВЕРКИ РЕПУТАЦИИ")
    for x in sigs:
        say(f"  {MARK[x['status']]} {x['src']}: {x['text']}")
    errors = {k: e for k, e in f["errors"].items() if k not in SIGNAL_KEYS and k.split()[-1] not in FEED_NAMES}
    if errors:
        say(f"\nНе удалось получить: {', '.join(errors)}" + ("" if details else " (подробности: -v)"))
    if details:
        for k, e in errors.items():
            say(f"  {k}: {e[:100]}")


def print_log(log: dict) -> None:
    say("\nПОВЕДЕНИЕ В ЛОГАХ")
    say(f"  Запросов: {log['requests']}, с {log['first']} по {log['last']}")
    robots = "запрашивал" if log["robots"] else "не запрашивал"
    say(f"  Пик: {max(log['minutes'].values(), default=0)} в минуту, robots.txt {robots}")
    codes = ", ".join(f"{k}xx: {n}" for k, n in sorted(log["statuses"].items()))
    say(f"  Ответы: {codes}")
    for ua, n in log["uas"].most_common(3):
        say(f"  User-Agent ({n}): {ua[:90] or 'пустой'}")
    for path, n in log["paths"].most_common(5):
        say(f"  {n:>6}  {path[:80]}")
    if log["attack_paths"]:
        say("  Атакующие запросы:")
        for path, n in log["attack_paths"].most_common(8):
            say(f"  {n:>6}  {path[:80]}")


def plain(value: object) -> object:
    """Counters and sets for json.dump."""
    if isinstance(value, set):
        return sorted(value)
    return str(value)


def analyse(ip: str, lists: tuple, ua: str | None, log: dict | None, active: bool) -> tuple:
    f = collect(ip, lists, ua, log, active)
    sigs = signals(f)
    return f, judge(f, sigs), sigs


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Кто стучится на ваш сервер: настоящий робот, сканер или атакующий бот.")
    ap.add_argument("ip", nargs="?", help="IP-адрес. Без него нужен --log: проверяются самые активные адреса из логов")
    ap.add_argument("--ua", help="User-Agent из логов: проверить, не подделка ли он")
    ap.add_argument(
        "-l", "--log", action="append", default=[], help="access-лог nginx или Apache, можно .gz, можно несколько"
    )
    ap.add_argument("--top", type=int, default=5, help="сколько самых активных адресов проверить без указания IP")
    ap.add_argument("--scan", action="store_true", help="самому проверить порты: подключается к адресу с вашего IP")
    ap.add_argument("-v", "--details", action="store_true", help="показать источники, которые не ответили")
    ap.add_argument("--json", action="store_true", help="вывести все данные в JSON")
    ap.error = lambda message: ap.exit(EXIT_ERROR, f"ошибка: {message}\n")  # exit 2 means "malicious" here
    a = ap.parse_args()
    if not a.ip and not a.log:
        ap.error("укажите IP-адрес или --log")
    if a.ua and not a.ip:
        ap.error("--ua относится к одному адресу, укажите его")
    if a.top < 1:
        ap.error("--top должен быть больше нуля")

    try:
        stats, skipped = read_logs(a.log) if a.log else ({}, 0)
    except (OSError, EOFError) as e:
        ap.error(f"не удалось прочитать лог: {e}")
    if a.ip:
        ip = clean_ip(a.ip)
        if not ip:
            ap.error(f"{a.ip} не похож на IP-адрес")
        if not ipaddress.ip_address(ip).is_global:
            ap.error(f"{ip} не публичный адрес: внешние источники о нём ничего не знают")
        ips = [ip]
    else:
        talkers = sorted(stats, key=lambda ip: -stats[ip]["requests"])
        ips = [ip for ip in talkers if ipaddress.ip_address(ip).is_global][: a.top]
        if not ips:
            ap.error(f"в логах нет публичных адресов (не разобрано строк: {skipped})")

    if not a.json:
        print(f"Проверяю адресов: {len(ips)}, это займёт до минуты...", file=sys.stderr)
    lists = load_lists()
    results = []
    for ip in ips:
        f, v, sigs = analyse(ip, lists, a.ua, stats.get(ip), a.scan)
        if a.log and ip not in stats:
            f["log_note"] = f"В логах адрес не найден. Не разобрано строк: {skipped}"
        results.append((f, v, sigs))

    if a.json:
        out = [{"facts": f, "verdict": v, "signals": sigs, "advice": advice(v, f)} for f, v, sigs in results]
        json.dump(out, sys.stdout, indent=1, default=plain)  # ASCII: outside data cannot reach a terminal raw
        print()
    elif a.ip:
        f, v, sigs = results[0]
        print_report(f, v, sigs, a.details)
    else:
        say(f"Самые активные адреса в логах (не разобрано строк: {skipped}):\n")
        for f, v, _ in results:
            say(f"{ICON[v['status']]} {f['ip']:<16} {stats[f['ip']]['requests']:>7} запр.  {v['title']}")
        for f, v, sigs in results:
            say("\n" + "=" * 70 + "\n")
            print_report(f, v, sigs, a.details)
    keys = {v["key"] for _, v, _ in results}
    return 2 if keys & {"fake", "malicious"} else 1 if keys & {"suspicious", "unverified"} else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()  # a crash must not read as "suspicious" to a script
        sys.exit(EXIT_ERROR)
