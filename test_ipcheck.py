import ipaddress
from collections import Counter

import pytest

from ipcheck import (
    add_request,
    advice,
    attack_kind,
    dnsbl_signals,
    feed_hits,
    greynoise_signal,
    in_nets,
    judge,
    log_signals,
    match_domain,
    new_stats,
    official_match,
    parse_asndrop,
    parse_ipsum,
    parse_log_line,
    parse_networks,
    parse_prefixes,
    signals,
    tls_names,
    ua_claim,
)

NO_FEEDS = {
    "tor": False,
    "ipsum": 0,
    "firehol": False,
    "drop": False,
    "asndrop": False,
    "cins": False,
    "et": False,
    "feodo": False,
}
GOOGLEBOT = ("Googlebot", "crawler", "Google")


def facts(**kw):
    return {"ip": "203.0.113.5", "errors": {}, "verified": [], "scanner": [], "claim": None, "feeds": NO_FEEDS} | kw


def verdict(**kw):
    f = facts(**kw)
    return judge(f, signals(f))


@pytest.mark.parametrize(
    "ptr, name",
    [
        ("crawl-66-249-66-1.googlebot.com", "Googlebot"),
        ("msnbot-40-77-167-1.search.msn.com", "Bingbot"),
        ("5-255-253-1.spider.yandex.com", "YandexBot"),
        ("census1.shodan.io", "Shodan"),
        ("googlebot.com.evil.example", None),
        ("fakegooglebot.com", None),
        ("1.2.3.4.bc.googleusercontent.com", None),  # any GCP customer gets this name
        (None, None),
    ],
)
def test_match_domain_needs_a_real_suffix(ptr, name):
    found = match_domain(ptr)
    assert (found[0] if found else None) == name


@pytest.mark.parametrize(
    "ua, op",
    [
        ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Google"),
        ("Mozilla/5.0 (compatible; bingbot/2.0)", "Bing"),
        ("Mozilla/5.0 (compatible; YandexBot/3.0)", "Yandex"),
        ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)", "OpenAI"),
        ("Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36", None),
        (None, None),
    ],
)
def test_ua_claim(ua, op):
    assert ua_claim(ua) == op


def test_official_prefixes_ipv4_ipv6_and_matching():
    nets = parse_prefixes({"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801:10::/64"}]})
    assert in_nets("66.249.64.5", nets) and in_nets("2001:4860:4801:10::1", nets)
    assert not in_nets("66.249.65.5", nets)
    assert official_match("66.249.64.5", {"Googlebot": nets}) == [GOOGLEBOT]


def test_feed_parsers():
    text = '# comment\n1.2.3.0/24\n\n5.6.7.8 ; note\n{"cidr":"9.9.9.0/24","sblid":"SBL1"}\n{"type":"metadata"}\n'
    assert [str(n) for n in parse_networks(text)] == ["1.2.3.0/24", "5.6.7.8/32", "9.9.9.0/24"]
    assert parse_ipsum("# x\n1.2.3.4\t7\n") == {"1.2.3.4": 7}
    assert parse_asndrop('{"asn":245,"cc":"US"}\n{"type":"metadata"}\n') == {245}


def test_feed_hits():
    feeds = {"tor": [ipaddress.ip_network("1.2.3.4/32")], "ipsum": {"1.2.3.4": 4}, "asndrop": {64500}}
    hits = feed_hits("1.2.3.4", 64500, feeds)
    assert hits["tor"] and hits["ipsum"] == 4 and hits["asndrop"] and not hits["drop"]


COMBINED = (
    '198.51.100.7 - - [07/Nov/2026:18:21:04 +0000] "GET /.env HTTP/1.1" 404 153 "-" '
    '"Mozilla/5.0 (compatible; Googlebot/2.1)"'
)


def test_parse_combined_log_line():
    r = parse_log_line(COMBINED)
    assert (r["ip"], r["method"], r["path"], r["status"]) == ("198.51.100.7", "GET", "/.env", 404)
    assert "Googlebot" in r["ua"]
    assert parse_log_line('2001:db8::1 - - [07/Nov/2026:18:21:04 +0000] "GET / HTTP/2.0" 200 1')["ua"] == ""
    assert parse_log_line('198.51.100.7 - - [07/Nov/2026:18:21:04 +0000] "\\x16\\x03" 400 0 "-" "-"')["status"] == 400
    assert parse_log_line("garbage") is None


@pytest.mark.parametrize(
    "path, kind",
    [
        ("/.env", "поиск секретов и бэкапов"),
        ("/.git/config", "поиск секретов и бэкапов"),
        ("/wp-login.php", "вход в WordPress"),
        ("/phpmyadmin/index.php", "поиск админок"),
        ("/cgi-bin/luci", "эксплойты"),
        ("/a?f=..%2f..%2fetc%2fpasswd", "эксплойты"),
        ("/search?q=1+UNION+SELECT+1", "инъекции"),
        ("/x?a=%24%7Bjndi:ldap://x%7D", "инъекции"),
        ("/", None),
        ("/blog/environment-setup", None),
        ("/products/select-union-jacket", None),
    ],
)
def test_attack_kind(path, kind):
    assert attack_kind(path) == kind


def log_of(paths, status=404):
    s = new_stats()
    for p in paths:
        add_request(s, {"when": "07/Nov/2026:18:21:04 +0000", "path": p, "status": status, "ua": "x", "method": "GET"})
    return s


def test_log_signals_weigh_attacks_and_error_share():
    assert log_signals(None) == []
    assert log_signals(log_of(["/.env"]))[0]["weight"] == 3
    assert log_signals(log_of(["/.env", "/wp-login.php", "/"]))[0]["weight"] == 5
    assert any("4xx" in x["text"] for x in log_signals(log_of(["/a"] * 25)))
    assert log_signals(log_of(["/a"] * 25, status=200)) == []


def test_dnsbl_spamhaus_codes():
    pbl = dnsbl_signals({"Spamhaus": ["127.0.0.10"]})[0]
    assert pbl["status"] == "info" and pbl["weight"] == 0  # a home address is not an offence
    assert dnsbl_signals({"Spamhaus": ["127.0.0.4"]})[0]["weight"] == 3
    assert dnsbl_signals({"Spamhaus": ["127.255.255.254"]})[0]["status"] == "err"
    assert dnsbl_signals({"SpamCop": []})[0]["status"] == "ok"
    assert dnsbl_signals({"DroneBL": ["127.0.0.13"]})[0]["weight"] == 2


def test_greynoise_signal():
    assert greynoise_signal(None)["status"] == "ok"
    assert greynoise_signal({"classification": "malicious", "name": "unknown"})["weight"] == 3
    assert greynoise_signal({"classification": "benign", "name": "GoogleBot"})["status"] == "ok"
    assert greynoise_signal({"classification": "unknown", "noise": True})["weight"] == 1


def test_verified_crawler_beats_blocklists():
    v = verdict(verified=[GOOGLEBOT], feeds=NO_FEEDS | {"ipsum": 5}, greynoise={"classification": "malicious"})
    assert v["key"] == "crawler" and v["status"] == "ok"


def test_fake_crawler_is_caught_even_with_clean_reputation():
    v = verdict(claim="Google")
    assert v["key"] == "fake" and v["status"] == "fail"
    # verified as a different operator than the User-Agent claims
    assert verdict(claim="Google", verified=[("Bingbot", "crawler", "Bing")])["key"] == "fake"


def test_malicious_needs_enough_evidence():
    assert verdict(feeds=NO_FEEDS | {"ipsum": 5}, blocklist_de={"attacks": 10, "reports": 1})["key"] == "malicious"
    assert verdict(feeds=NO_FEEDS | {"ipsum": 5})["key"] == "suspicious"
    assert verdict(log=log_of(["/.env", "/wp-login.php", "/.git/config"]))["key"] == "malicious"


def test_clean_address_is_unknown_not_safe():
    v = verdict()
    assert v["key"] == "unknown" and v["confidence"] == "низкая"
    assert any("не доказывает безопасность" in line for line in advice(v, facts()))


def test_scanner_tor_and_datacenter():
    assert verdict(scanner=["Shodan"])["key"] == "scanner"
    assert verdict(greynoise={"classification": "benign", "name": "Censys"})["key"] == "scanner"
    assert verdict(feeds=NO_FEEDS | {"tor": True})["key"] == "tor"
    # every list flags exit nodes, that alone must not convict one
    assert (
        verdict(feeds=NO_FEEDS | {"tor": True, "ipsum": 5}, blocklist_de={"attacks": 9, "reports": 1})["key"] == "tor"
    )
    # attacks through Tor are still attacks
    assert (
        verdict(feeds=NO_FEEDS | {"tor": True}, log=log_of(["/.env", "/.git", "/wp-login.php"]))["key"] == "malicious"
    )
    f = facts(flags={"hosting": True}, verified=[GOOGLEBOT])
    assert not [x for x in signals(f) if "дата-центре" in x["text"]]  # crawlers live in data centres


def test_failed_source_is_reported_not_counted_as_clean():
    f = facts(errors={"greynoise": "HTTP 429"})
    grey = next(x for x in signals(f) if x["src"] == "GreyNoise")
    assert grey["status"] == "err"


def test_advice_blocks_attackers_only():
    bad = facts(rdap={"abuse": ["abuse@example.net"]})
    v = {"key": "malicious"}
    assert any("ufw deny from 203.0.113.5" in line for line in advice(v, bad))
    assert any("abuse@example.net" in line for line in advice(v, bad))
    assert not any("ufw" in line for line in advice({"key": "crawler"}, facts(verified=[GOOGLEBOT])))


def test_tls_names_from_der_bytes():
    der = b"\x30\x82\x01example.org\x82\x0bwww.example.org\x86http://ocsp.example.net/x"
    assert "www.example.org" in tls_names(der) and "ocsp.example.net" not in tls_names(der)


def test_log_stats_track_robots_and_uas():
    s = new_stats()
    add_request(
        s, {"when": "07/Nov/2026:18:21:04 +0000", "path": "/robots.txt", "status": 200, "ua": "bot", "method": "GET"}
    )
    assert s["robots"] and s["uas"] == Counter({"bot": 1}) and s["statuses"][2] == 1
