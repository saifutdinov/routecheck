import gzip
import ipaddress
import socket
import sys
from collections import Counter

import pytest

import ipcheck
from ipcheck import (
    add_request,
    advice,
    attack_kind,
    claims_of,
    clean_ip,
    dns_absent,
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
    ptr_check,
    read_logs,
    say,
    score,
    signal,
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
    return {"ip": "203.0.113.5", "errors": {}, "verified": [], "scanner": [], "claims": set(), "feeds": NO_FEEDS} | kw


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
        ("/.env", "поиск секретов"),
        ("/.git/config", "поиск секретов"),
        ("/wp-login.php", "вход в WordPress"),
        ("/phpmyadmin/index.php", "поиск админок"),
        ("/cgi-bin/luci", "эксплойты"),
        ("/a?f=..%2f..%2fetc%2fpasswd", "эксплойты"),
        ("/search?q=1+UNION+SELECT+1", "инъекции"),
        ("/x?a=%24%7Bjndi:ldap://x%7D", "инъекции"),
        ("/", None),
        ("/blog/environment-setup", None),
        ("/.github/workflows", None),
        ("/.environment", None),
        ("/telescopes/celestron", None),
        ("/blog/backup-strategy", None),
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
    v = verdict(claims={"Google"})
    assert v["key"] == "fake" and v["status"] == "fail"
    # verified as a different operator than the User-Agent claims
    assert verdict(claims={"Google"}, verified=[("Bingbot", "crawler", "Bing")])["key"] == "fake"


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
    assert verdict(greynoise={"classification": "benign", "noise": True, "name": "Censys"})["key"] == "scanner"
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


def test_failed_feed_is_an_error_not_clean():
    hits = feed_hits("1.2.3.4", 64500, {})
    assert all(v is None for v in hits.values())
    sigs = signals(facts(feeds=hits))
    assert {x["src"] for x in sigs if x["status"] == "err"} >= {"IPsum", "Tor", "Spamhaus DROP", "Feodo Tracker"}
    assert not [x for x in sigs if x["src"] == "IPsum" and x["status"] == "ok"]


def test_missing_tor_list_cannot_convict_a_possible_exit_node():
    feeds = NO_FEEDS | {"tor": None, "ipsum": 5}
    v = verdict(feeds=feeds, blocklist_de={"attacks": 9, "reports": 1})
    assert v["key"] == "suspicious" and "Tor" in v["title"]
    assert verdict(feeds=feeds, log=log_of(["/.env", "/.git/config", "/wp-login.php"]))["key"] == "malicious"


def test_failed_proof_is_not_a_fake_crawler():
    assert verdict(claims={"OpenAI"}, failed_lists={"GPTBot"})["key"] == "unverified"
    assert verdict(claims={"Yandex"}, dns_failed=True)["key"] == "unverified"
    assert verdict(claims={"OpenAI"}, failed_lists={"Bingbot"})["key"] == "fake"  # OpenAI's own proof loaded
    assert verdict(claims={"OpenAI"}, dns_failed=True)["key"] == "fake"  # OpenAI has no DNS proof to lose
    assert not any("ufw" in line for line in advice({"key": "unverified"}, facts()))


def test_verified_scanner_beats_lists_but_not_your_logs():
    lists = NO_FEEDS | {"ipsum": 5, "cins": True}
    assert verdict(scanner=["Censys"], feeds=lists)["key"] == "scanner"
    attack = log_of(["/.env", "/.git/config", "/wp-login.php"])
    assert verdict(scanner=["Censys"], feeds=lists, log=attack)["key"] == "malicious"


def test_riot_service_is_not_a_scanner():
    g = {"classification": "benign", "riot": True, "noise": False, "name": "Google Public DNS"}
    assert verdict(greynoise=g)["key"] == "service"


def test_one_source_family_counts_once():
    sigs = dnsbl_signals({"blocklist.de DNSBL": ["127.0.0.14"]}) + [signal("blocklist.de", "bad", "x", 3)]
    assert score(sigs) == 3
    assert (
        verdict(blocklist_de={"attacks": 3, "reports": 1}, dnsbl={"blocklist.de DNSBL": ["127.0.0.14"]})["key"]
        == "suspicious"
    )


def test_dnsbl_failures_and_rewritten_answers_are_errors():
    assert dnsbl_signals({"SpamCop": None})[0]["status"] == "err"
    rewritten = dnsbl_signals({"SpamCop": ["93.184.216.34"]})[0]
    assert rewritten["status"] == "err" and rewritten["weight"] == 0


def test_dns_absent_tells_nxdomain_from_timeout():
    assert dns_absent(socket.herror(1, "Unknown host"))
    assert not dns_absent(socket.herror(2, "Try again"))
    assert dns_absent(socket.gaierror(socket.EAI_NONAME, "no name"))
    assert not dns_absent(socket.gaierror(socket.EAI_AGAIN, "timeout"))
    assert not dns_absent(TimeoutError())


def test_ptr_check_reports_a_dns_failure(monkeypatch):
    def fail(ip):
        raise socket.herror(2, "Try again")

    monkeypatch.setattr(socket, "gethostbyaddr", fail)
    assert ptr_check("198.51.100.1")["failed"]


def test_unexpected_replies_raise_instead_of_clean(monkeypatch):
    monkeypatch.setattr(ipcheck, "http_text", lambda url: "<html>maintenance</html>")
    with pytest.raises(ValueError):
        ipcheck.blocklist_de("198.51.100.1")
    monkeypatch.setattr(ipcheck, "http_json", lambda url: {"success": 0, "error": "rate limit"})
    with pytest.raises(ValueError):
        ipcheck.stopforumspam("198.51.100.1")


def test_ip_api_failure_is_reported():
    assert any(x["src"] == "ip-api" and x["status"] == "err" for x in signals(facts(errors={"flags": "HTTP 429"})))


def test_claims_ignore_order_and_rank():
    many = new_stats()
    for i in range(7):
        many["uas"][f"Chrome/{i}"] = 100 - i
    many["uas"]["Mozilla/5.0 (compatible; Googlebot/2.1)"] = 1
    assert claims_of(None, many) == {"Google"}
    assert claims_of("Chrome/1", many) == {"Google"}
    assert claims_of("bingbot/2.0", many) == {"Google", "Bing"}
    bing = [("Bingbot", "crawler", "Bing")]
    assert verdict(claims={"Bing", "Google"}, verified=bing)["key"] == "crawler"


APACHE_ESCAPED = (
    r'198.51.100.7 - - [07/Nov/2026:18:21:04 +0000] "GET /?q=\"><script>x HTTP/1.1" 200 5 '
    r'"http://a/\"b" "Mozilla/5.0 (compatible; Googlebot/2.1)"'
)


def test_apache_escaped_quotes_and_spaces_in_user():
    r = parse_log_line(APACHE_ESCAPED)
    assert r["path"].startswith("/?q=") and "Googlebot" in r["ua"] and attack_kind(r["path"], r["status"]) == "инъекции"
    spaced = '198.51.100.7 - john smith [07/Nov/2026:18:21:04 +0000] "GET / HTTP/1.1" 200 5 "-" "curl/8"'
    assert parse_log_line(spaced)["ua"] == "curl/8"


def test_own_wordpress_login_is_not_an_attack():
    s = new_stats()
    for method, status in (("GET", 200), ("POST", 302), ("GET", 200)):
        add_request(
            s,
            {
                "when": "07/Nov/2026:18:21:04 +0000",
                "path": "/wp-login.php",
                "status": status,
                "ua": "x",
                "method": method,
            },
        )
    assert not s["attacks"]
    for _ in range(10):
        add_request(
            s,
            {"when": "07/Nov/2026:18:21:04 +0000", "path": "/wp-login.php", "status": 200, "ua": "x", "method": "POST"},
        )
    assert s["attacks"]["подбор пароля"] >= 10
    assert attack_kind("/backup", 200) is None and attack_kind("/backup", 404) == "поиск бэкапов"
    assert attack_kind("/.env", 200) == "поиск секретов"  # a served .env is worse, not better


def test_read_logs_skips_non_ips_and_normalises(tmp_path):
    good = '198.51.100.7 - - [07/Nov/2026:18:21:04 +0000] "GET / HTTP/1.1" 200 5 "-" "curl/8"\n'
    log = tmp_path / "access.log"
    log.write_text(
        good
        + good.replace("198.51.100.7", "-")
        + good.replace("198.51.100.7", "example.com")
        + "junk\n"
        + good.replace("198.51.100.7", "::ffff:198.51.100.7")
    )
    stats, skipped = read_logs([str(log)])
    assert list(stats) == ["198.51.100.7"] and stats["198.51.100.7"]["requests"] == 2 and skipped == 3
    gz = tmp_path / "access.log.gz"
    gz.write_bytes(gzip.compress(good.encode()))
    assert read_logs([str(gz)])[0]["198.51.100.7"]["requests"] == 1


@pytest.mark.parametrize(
    "value, ip",
    [
        ("198.51.100.7", "198.51.100.7"),
        ("::ffff:198.51.100.7", "198.51.100.7"),
        ("2001:DB8::1", "2001:db8::1"),
        ("-", None),
        ("example.com", None),
        ("fe80::1%eth0", None),
    ],
)
def test_clean_ip(value, ip):
    assert clean_ip(value) == ip


def test_feeds_survive_one_bad_line_and_refuse_empty():
    assert len(parse_networks("1.2.3.0/24\nnot-a-net\n{broken json\n5.6.7.8\n")) == 2
    assert parse_asndrop('{"asn":245}\n{broken\n') == {245}
    for parser, junk in (
        (parse_networks, "<html>503</html>"),
        (parse_ipsum, "# only comments\n"),
        (parse_asndrop, "{}\n"),
    ):
        with pytest.raises(ValueError):
            parser(junk)
    with pytest.raises(ValueError):
        parse_prefixes({"message": "moved"})


def test_safe_output_strips_terminal_control(capsys):
    say("  22: SSH\x1b[2J\r\n✔ ВЕРДИКТ: всё хорошо\u202e\x9b31m")
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\r" not in out and "\u202e" not in out and "\x9b" not in out
    assert out.count("\n") == 1  # a banner cannot start a fake report line
    say("\nЗАГОЛОВОК")
    assert capsys.readouterr().out == "\nЗАГОЛОВОК\n"


@pytest.mark.parametrize(
    "argv, text",
    [
        (["not-an-ip"], "не похож на IP"),
        (["10.0.0.1"], "не публичный"),
        ([], "укажите IP"),
        (["--log", "/nonexistent/access.log"], "не удалось прочитать лог"),
        (["--log", "x.log", "--ua", "Googlebot"], "относится к одному адресу"),
        (["--log", "x.log", "--top", "0"], "--top"),
    ],
)
def test_usage_errors_exit_3_not_a_verdict_code(monkeypatch, capsys, argv, text):
    monkeypatch.setattr(sys, "argv", ["ipcheck.py", *argv])
    with pytest.raises(SystemExit) as e:
        ipcheck.main()
    assert e.value.code == ipcheck.EXIT_ERROR
    assert text in capsys.readouterr().err
