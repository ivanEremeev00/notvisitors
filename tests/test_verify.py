from __future__ import annotations

import json
import socket

import pytest
from conftest import CLAUDEBOT, GOOGLEBOT, GPTBOT, REAL, agent, category, hit

from notvisitors import net
from notvisitors.net import SPOOFED, UNKNOWN, UNLISTED, UNVERIFIABLE, VERIFIED, PrefixSet, Verifier, address, is_proxy

YANDEX = "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"
META = "meta-externalagent/1.1"


@pytest.fixture
def dns(monkeypatch):
    """names: address -> host. forward: host -> addresses (default: agrees with the reverse record)."""

    def install(names, forward=None):
        calls = []

        def reverse(ip):
            calls.append(ip)
            found = names.get(ip, socket.herror(1, "Unknown host"))
            if isinstance(found, Exception):
                raise found
            return found, [], [ip]

        def lookup(host, port):
            back = (forward or {}).get(host, [ip for ip, h in names.items() if h == host])
            return [(None, None, None, "", (ip, 0)) for ip in back]

        monkeypatch.setattr(socket, "gethostbyaddr", reverse)
        monkeypatch.setattr(socket, "getaddrinfo", lookup)
        return calls

    return install


@pytest.fixture
def ranges(monkeypatch):
    """The vendors' lists, served without a network."""

    def install(broken=False):
        def fetch(url, *args, **kwargs):
            if broken:
                raise OSError("offline")
            found = next(e["prefixes"] for e in net.bundled_ranges()["sets"].values() if e["url"] == url)
            return json.dumps({"prefixes": [{"ipv6Prefix" if ":" in p else "ipv4Prefix": p} for p in found]}).encode()

        monkeypatch.setattr(net, "fetch", fetch)

    return install


def test_offline_uses_published_ranges_and_accuses_nobody(analyze):
    report = analyze(
        hit(ua=GPTBOT, ip=REAL["GPTBot"]),
        hit(ua=GPTBOT, ip="203.0.113.8"),
        hit(ua=YANDEX, ip="203.0.113.9"),
        hit(ua=META, ip="203.0.113.10"),
    )
    assert agent(report, "GPTBot")["check"] == {VERIFIED: 1, UNLISTED: 1}
    assert agent(report, "YandexBot")["check"] == {UNKNOWN: 1}
    assert agent(report, "meta-externalagent")["check"] == {UNVERIFIABLE: 1}
    assert category(report, "impostor")["requests"] == 0
    assert any("--verify-dns" in n for n in report["notes"])


def test_offline_fake_that_also_attacks(analyze):
    report = analyze(hit(ua=GOOGLEBOT, ip="203.0.113.8"), hit("/.env", ua=GOOGLEBOT, ip="203.0.113.8", status=404))
    assert category(report, "impostor")["requests"] == 2


def test_fake_googlebot_is_caught(analyze, dns, ranges):
    ranges()
    dns({"203.0.113.8": "vps8.cheap-hosting.example", "203.0.113.9": "crawl-1.googlebot.com.evil.example"})
    report = analyze(
        hit(ua=GOOGLEBOT, ip=REAL["Googlebot"]),
        hit(ua=GOOGLEBOT, ip="203.0.113.8"),
        hit(ua=GOOGLEBOT, ip="203.0.113.9"),
        hit(ua=GOOGLEBOT, ip="203.0.113.10"),
        online=True,
    )
    assert report["checks"]["impostors"] == [{"claimed": "Googlebot", "requests": 3, "unique_ips": 3}]
    assert category(report, "search_engine")["requests"] == 1


def test_reverse_dns_must_be_confirmed_forward(analyze, dns, ranges):
    ranges()
    dns({"203.0.113.8": "crawl-9.googlebot.com"}, forward={"crawl-9.googlebot.com": ["66.249.66.1"]})
    assert category(analyze(hit(ua=GOOGLEBOT, ip="203.0.113.8"), online=True), "impostor")["requests"] == 1


def test_rdns_only_vendor(analyze, dns, ranges):
    ranges()
    dns({"203.0.113.9": "5-255-231-1.spider.yandex.com"})
    assert agent(analyze(hit(ua=YANDEX, ip="203.0.113.9"), online=True), "YandexBot")["check"] == {VERIFIED: 1}


def test_ranges_only_vendors(analyze, dns, ranges):
    ranges()
    dns({})
    report = analyze(
        hit(ua=GPTBOT, ip="203.0.113.8"),
        hit(ua=CLAUDEBOT, ip="203.0.113.9"),
        hit(ua=CLAUDEBOT, ip=REAL["ClaudeBot"]),
        online=True,
    )
    assert {i["claimed"] for i in report["checks"]["impostors"]} == {"GPTBot", "ClaudeBot"}
    assert category(report, "ai_crawler")["requests"] == 1


def test_claude_user_outside_the_list_is_not_called_fake(analyze, dns, ranges):
    ranges()
    dns({})
    ua = "Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)"
    assert agent(analyze(hit(ua=ua, ip="203.0.113.8"), online=True), "Claude-User")["check"] == {UNVERIFIABLE: 1}


def test_no_accusation_when_the_check_could_not_run(analyze, dns, ranges):
    ranges(broken=True)
    dns({"203.0.113.9": socket.herror(2, "try again")})
    report = analyze(hit(ua=GPTBOT, ip="203.0.113.8"), hit(ua=YANDEX, ip="203.0.113.9"), online=True)
    assert category(report, "impostor")["requests"] == 0
    assert agent(report, "YandexBot")["check"] == {UNKNOWN: 1}
    assert any("could not refresh" in n for n in report["notes"])


def test_a_cloud_vm_is_not_google(analyze, dns, ranges):
    """Every Google Cloud VM has a googleusercontent.com name. Google's own fetchers have gae.googleusercontent.com."""
    ranges()
    names = {
        "203.0.113.8": "8.113.0.203.bc.googleusercontent.com",
        "203.0.113.9": "203-0-113-9.gae.googleusercontent.com",
    }
    dns(names)
    ua = "Mozilla/5.0 (compatible; Google-Site-Verification/1.0)"
    report = analyze(*(hit(ua=ua, ip=ip) for ip in names), online=True)
    assert report["checks"]["requests"]["spoofed"] == 1 and report["checks"]["requests"]["verified"] == 1


def test_cache(registry, dns, ranges, tmp_path):
    ranges()
    calls = dns({"203.0.113.9": "a.spider.yandex.com"})
    claims = {("YandexBot", "203.0.113.9"), ("Googlebot", "203.0.113.8")}
    first = Verifier(True).check_all(claims, registry.by_name)
    assert len(calls) == 2
    assert (
        Verifier(True).check_all(claims, registry.by_name)
        == first
        == {("YandexBot", "203.0.113.9"): VERIFIED, ("Googlebot", "203.0.113.8"): SPOOFED}
    )
    assert len(calls) == 2
    stored = tmp_path / "cache/notvisitors/rdns.json"
    assert stored.stat().st_mode & 0o077 == 0
    stored.write_text("not json")
    Verifier(True).check_all(claims, registry.by_name)
    assert len(calls) == 4
    stored.unlink()
    Verifier(True, use_cache=False).check_all(claims, registry.by_name)
    assert not stored.exists()


def test_extra_ranges(analyze):
    assert agent(
        analyze(hit(ua=GPTBOT, ip="203.0.113.8"), extra_ranges={"openai-gptbot": ["203.0.113.0/24"]}), "GPTBot"
    )["check"] == {VERIFIED: 1}


def test_prefix_set_agrees_with_ipaddress():
    import ipaddress
    import random

    rnd = random.Random(1)
    nets = [ipaddress.ip_network((rnd.getrandbits(32), rnd.randint(8, 32)), strict=False) for _ in range(300)]
    fast = PrefixSet([str(n) for n in nets])
    for _ in range(3000):
        ip = ipaddress.ip_address(rnd.getrandbits(32))
        assert (ip in fast) == any(ip in n for n in nets)
    assert address("2001:db8::1") not in fast and None not in fast


def test_addresses():
    assert str(address("::ffff:203.0.113.5")) == "203.0.113.5"
    assert str(address("203.0.113.5:8080")) == "203.0.113.5"
    assert str(address("[2001:db8::1]")) == "2001:db8::1"
    assert address("unknown") is None
    assert is_proxy("10.1.2.3") and is_proxy("::1") and is_proxy("104.16.0.1") and is_proxy("fd00::1")
    assert not is_proxy("203.0.113.5") and not is_proxy("8.8.8.8") and not is_proxy("nonsense")


def test_fetch_refuses_other_schemes():
    with pytest.raises(ValueError):
        net.fetch("file:///etc/passwd")
