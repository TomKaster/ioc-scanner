from __future__ import annotations

import pytest

from ioc_scanner.extract import Allowlist, extract
from ioc_scanner.extract.extractor import _psl, normalize_domain, normalize_ip
from ioc_scanner.models import Indicator, IndicatorType

T = IndicatorType

MD5 = "d41d8cd98f00b204e9800998ecf8427e"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def pairs(text: str, **kwargs: object) -> list[tuple[str, str]]:
    return [(i.type.value, i.value) for i in extract(text, **kwargs)]  # type: ignore[arg-type]


def values(text: str, kind: IndicatorType, **kwargs: object) -> list[str]:
    return [i.value for i in extract(text, **kwargs) if i.type is kind]  # type: ignore[arg-type]


def direct(text: str, **kwargs: object) -> list[Indicator]:
    return [i for i in extract(text, **kwargs) if i.derived_from is None]  # type: ignore[arg-type]


# --- Hashes -----------------------------------------------------------------------------------


def test_hashes_of_each_length() -> None:
    assert pairs(f"{MD5} {SHA1} {SHA256}") == [("md5", MD5), ("sha1", SHA1), ("sha256", SHA256)]


def test_hashes_are_lowercased_and_keep_original() -> None:
    (ind,) = extract(SHA256.upper())
    assert ind.value == SHA256
    assert ind.original == SHA256.upper()


@pytest.mark.parametrize(
    "text",
    [
        MD5 + "ab",  # 34 hex: no MD5 inside
        "ab" + SHA1,  # 42 hex
        SHA256 + SHA256,  # 128 hex (e.g. a SHA512): no SHA256 inside
        SHA256 + "0",  # 65 hex
        "x" + MD5,  # glued to a word
        MD5 + "g",
    ],
)
def test_hash_inside_longer_string_is_ignored(text: str) -> None:
    assert extract(text) == []


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (f"md5:{MD5}", "md5"),
        (f"sha1={SHA1};", "sha1"),
        (f'"sha256": "{SHA256}",', "sha256"),
        (f"({MD5})", "md5"),
        (f"hash_{MD5}", "md5"),
    ],
)
def test_hash_with_surrounding_punctuation(text: str, kind: str) -> None:
    assert [i.type.value for i in extract(text)] == [kind]


def test_hash_noise_is_dropped() -> None:
    assert extract("0" * 32 + " " + "f" * 64) == []


# --- IPv4 -------------------------------------------------------------------------------------


def test_public_ipv4() -> None:
    assert pairs("seen 8.8.8.8 and 1.1.1.1") == [("ipv4", "8.8.8.8"), ("ipv4", "1.1.1.1")]


@pytest.mark.parametrize(
    "ip",
    [
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.10.10",  # link-local
        "100.64.0.1",  # carrier-grade NAT
        "192.0.2.1",  # TEST-NET-1
        "198.51.100.7",  # TEST-NET-2
        "203.0.113.9",  # TEST-NET-3
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",  # multicast
        "240.0.0.1",  # reserved
    ],
)
def test_private_and_reserved_ipv4_dropped(ip: str) -> None:
    assert extract(f"host {ip} talked") == []


@pytest.mark.parametrize(
    "text",
    [
        "1.2.3.4.5",
        "v1.2.3.4",
        "1.2.3.4a",
        "a1.2.3.4",
        "999.1.1.1",
        "8.8.8.256",
        "008.8.8.8",  # leading zeros are ambiguous (octal): rejected
        "1.2.3",
    ],
)
def test_not_an_ipv4(text: str) -> None:
    assert values(text, T.IPV4) == []


@pytest.mark.parametrize(
    "text",
    ["8.8.8.8.", "8.8.8.8,", "(8.8.8.8)", "[8.8.8.8]", "8.8.8.8:443", "'8.8.8.8'", "8.8.8.8;"],
)
def test_ipv4_trailing_punctuation(text: str) -> None:
    assert values(text, T.IPV4) == ["8.8.8.8"]


@pytest.mark.parametrize("text", ["8.8.8[.]8", "8[.]8[.]8[.]8", "8(.)8(.)8(.)8", "8[dot]8.8.8"])
def test_defanged_ipv4(text: str) -> None:
    (ind,) = extract(text)
    assert ind.value == "8.8.8.8"
    assert ind.original == text


# --- IPv6 -------------------------------------------------------------------------------------


def test_public_ipv6_is_compressed() -> None:
    assert pairs("dst 2606:4700:4700:0000:0000:0000:0000:1111") == [
        ("ipv6", "2606:4700:4700::1111")
    ]


def test_ipv6_zone_id_is_dropped_from_value() -> None:
    (ind,) = extract("via 2606:4700:4700::1111%eth0 ok")
    assert ind.value == "2606:4700:4700::1111"
    assert ind.original == "2606:4700:4700::1111%eth0"


@pytest.mark.parametrize(
    "ip",
    ["::1", "::", "fe80::1", "fe80::1%eth0", "fc00::1", "fd12:3456::1", "2001:db8::1", "ff02::1"],
)
def test_private_and_reserved_ipv6_dropped(ip: str) -> None:
    assert extract(f"addr {ip} end") == []


def test_ipv4_mapped_ipv6_becomes_ipv4() -> None:
    assert pairs("::ffff:8.8.8.8") == [("ipv4", "8.8.8.8")]


@pytest.mark.parametrize(
    "text", ["at 12:30:45 UTC", "mac 00:1a:2b:3c:4d:5e", "a:b:c", "ERROR:main:fail", "1:2"]
)
def test_not_an_ipv6(text: str) -> None:
    assert values(text, T.IPV6) == []


def test_ipv6_trailing_punctuation() -> None:
    assert values("seen 2606:4700:4700::1111.", T.IPV6) == ["2606:4700:4700::1111"]
    assert values("(2606:4700:4700::1111)", T.IPV6) == ["2606:4700:4700::1111"]


# --- Domains ----------------------------------------------------------------------------------


def test_domains_are_lowercased_without_trailing_dot() -> None:
    assert values("Query for WWW.Example.COM. done", T.DOMAIN) == ["www.example.com"]


@pytest.mark.parametrize(
    "text",
    [
        "evil[.]com",
        "evil(.)com",
        "evil[dot]com",
        "evil (dot) com",
        "evil{.}com",
    ],
)
def test_defanged_domain(text: str) -> None:
    (ind,) = extract(text)
    assert (ind.type, ind.value) == (T.DOMAIN, "evil.com")
    assert ind.original == text.strip()


def test_multi_level_public_suffix() -> None:
    assert values("bank.co.uk and a.b.example.com.au", T.DOMAIN) == [
        "bank.co.uk",
        "a.b.example.com.au",
    ]


@pytest.mark.parametrize(
    "text",
    [
        "svchost.exe",
        "config.json",
        "report.pdf",
        "payload.dll",
        "run.ps1",
        "notes.txt",
        "C:\\Windows\\System32\\cmd.exe",
        "node.js",
        "index.html",
        "archive.tar.gz",
        "foo.local",
        "printer.lan",
        "co.uk",  # a bare public suffix is not a domain
    ],
)
def test_filenames_and_non_public_suffixes_are_not_domains(text: str) -> None:
    assert values(text, T.DOMAIN) == []


@pytest.mark.parametrize("text", ["invoice.zip", "setup.py", "install.sh", "README.md", "clip.mov"])
def test_filename_like_real_tlds_dropped_when_not_defanged(text: str) -> None:
    assert extract(text) == []


@pytest.mark.parametrize(
    ("text", "domain"),
    [
        ("evil[.]zip", "evil.zip"),
        ("setup[.]py", "setup.py"),
        ("hxxp://evil[.]zip/x", "evil.zip"),
        ("http://evil.zip/x", "evil.zip"),
        ("bob@evil.zip", "evil.zip"),
    ],
)
def test_filename_like_real_tlds_kept_when_defanged_or_in_url(text: str, domain: str) -> None:
    assert values(text, T.DOMAIN) == [domain]


def test_psl_is_bundled_snapshot_without_network() -> None:
    psl = _psl()
    assert tuple(psl.suffix_list_urls) == ()
    assert psl.fallback_to_snapshot


def test_idn_domain_is_punycoded() -> None:
    (ind,) = extract("visit \u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444 now")
    assert ind.value == "xn--e1afmkfd.xn--p1ai"
    assert ind.original == "\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444"


@pytest.mark.parametrize(
    "text", ["example.com.", "example.com,", "(example.com)", '"example.com"', "example.com;"]
)
def test_domain_trailing_punctuation(text: str) -> None:
    assert values(text, T.DOMAIN) == ["example.com"]


def test_domain_never_cut_short() -> None:
    # The match must not stop inside a longer dotted token that fails validation.
    assert values("file.example.notatld", T.DOMAIN) == []


def test_version_numbers_are_not_domains() -> None:
    assert extract("upgraded to v2.4.1 and 3.12") == []


# --- URLs -------------------------------------------------------------------------------------


def test_url_keeps_full_form_and_derives_host() -> None:
    result = extract("hit hxxps://Evil[.]Example[.]com/Path/a.php?q=1&r=2#frag today")
    assert [(i.type, i.value, i.derived_from) for i in result] == [
        (T.URL, "https://evil.example.com/Path/a.php?q=1&r=2#frag", None),
        (T.DOMAIN, "evil.example.com", "https://evil.example.com/Path/a.php?q=1&r=2#frag"),
    ]
    assert result[0].original == "hxxps://Evil[.]Example[.]com/Path/a.php?q=1&r=2#frag"


@pytest.mark.parametrize(
    ("text", "url"),
    [
        ("(see http://evil.com/a)", "http://evil.com/a"),
        ("go to http://evil.com/a.", "http://evil.com/a"),
        ("http://evil.com/a, then", "http://evil.com/a"),
        ("[http://evil.com/a]", "http://evil.com/a"),
        ('"http://evil.com/a"', "http://evil.com/a"),
        ("<http://evil.com/a>", "http://evil.com/a"),
        ("http://en.wikipedia.org/wiki/Foo_(bar)", "http://en.wikipedia.org/wiki/Foo_(bar)"),
        ("http://evil.com/a!", "http://evil.com/a"),
    ],
)
def test_url_trailing_punctuation(text: str, url: str) -> None:
    assert values(text, T.URL) == [url]


def test_url_with_ip_host_derives_ip() -> None:
    assert pairs("http://1.1.1.1:8080/x") == [
        ("url", "http://1.1.1.1:8080/x"),
        ("ipv4", "1.1.1.1"),
    ]


def test_url_with_ipv6_host() -> None:
    assert pairs("http://[2606:4700:4700::1111]/x") == [
        ("url", "http://[2606:4700:4700::1111]/x"),
        ("ipv6", "2606:4700:4700::1111"),
    ]


def test_url_with_private_host_keeps_url_but_derives_nothing() -> None:
    assert pairs("http://10.0.0.5/admin") == [("url", "http://10.0.0.5/admin")]


def test_url_contents_are_not_extracted_separately() -> None:
    # The path's filename-like token and the hash in the path are part of the URL only.
    text = f"https://cdn.evil.com/drop/{MD5}/payload.exe"
    assert pairs(text) == [("url", text), ("domain", "cdn.evil.com")]


def test_ftp_url() -> None:
    assert values("fxp://files.evil.com/x.bin", T.URL) == ["ftp://files.evil.com/x.bin"]


# --- Emails -----------------------------------------------------------------------------------


def test_email_derives_domain() -> None:
    result = extract("From: Bad.Guy@Phish-Domain.NET")
    assert [(i.type, i.value, i.derived_from) for i in result] == [
        (T.EMAIL, "bad.guy@phish-domain.net", None),
        (T.DOMAIN, "phish-domain.net", "bad.guy@phish-domain.net"),
    ]


@pytest.mark.parametrize(
    "text", ["bad[@]phish[.]net", "bad[at]phish(.)net", "bad (at) phish [dot] net"]
)
def test_defanged_email(text: str) -> None:
    emails = [i for i in extract(text) if i.type is T.EMAIL]
    assert [e.value for e in emails] == ["bad@phish.net"]
    assert emails[0].original == text


def test_email_with_invalid_domain_is_dropped() -> None:
    assert extract("admin@localhost and root@server.local") == []


def test_email_domain_not_reported_as_direct_domain() -> None:
    assert direct("x@evil.com") == extract("x@evil.com")[:1]


# --- Derived, dedupe, ordering ----------------------------------------------------------------


def test_direct_indicator_wins_over_derived_duplicate() -> None:
    result = extract("evil.com hosts http://evil.com/x and admin@evil.com")
    domains = [i for i in result if i.type is T.DOMAIN]
    assert len(domains) == 1
    assert domains[0].derived_from is None


def test_derived_indicators_come_after_direct_ones() -> None:
    result = extract("http://a-evil.com/x then 8.8.8.8")
    assert [i.type for i in result] == [T.URL, T.IPV4, T.DOMAIN]


def test_no_derived() -> None:
    assert pairs("http://evil.com/x a@b-evil.com", derived=False) == [
        ("url", "http://evil.com/x"),
        ("email", "a@b-evil.com"),
    ]


def test_dedupe_across_case_and_defanging() -> None:
    text = f"evil.com EVIL.COM evil[.]com {MD5} {MD5.upper()} 8.8.8.8 8.8.8[.]8"
    assert pairs(text) == [("domain", "evil.com"), ("md5", MD5), ("ipv4", "8.8.8.8")]


def test_first_original_is_kept_on_dedupe() -> None:
    (ind,) = extract("evil[.]com then evil.com")
    assert ind.original == "evil[.]com"


def test_results_follow_text_order() -> None:
    text = f"{SHA256} evil.com 8.8.8.8 http://x-evil.com/ a@y-evil.com {MD5}"
    assert [i.type for i in direct(text)] == [T.SHA256, T.DOMAIN, T.IPV4, T.URL, T.EMAIL, T.MD5]


def test_empty_and_whitespace() -> None:
    assert extract("") == []
    assert extract("   \n\t ") == []


# --- Allowlist --------------------------------------------------------------------------------


def test_allowlist_suffix_matching() -> None:
    text = "corp.example.com a.corp.example.com b.a.corp.example.com xcorp.example.com"
    assert values(text, T.DOMAIN, allowlist=["corp.example.com"]) == ["xcorp.example.com"]


def test_allowlist_applies_to_url_hosts_and_email_domains() -> None:
    text = "http://intra.corp.example.com/x bob@corp.example.com http://evil.com/"
    assert pairs(text, allowlist=["corp.example.com"]) == [
        ("url", "http://evil.com/"),
        ("domain", "evil.com"),
    ]


def test_allowlist_ips_and_cidrs() -> None:
    text = "8.8.8.8 8.8.4.4 1.1.1.1 2606:4700:4700::1111"
    assert pairs(text, allowlist=["8.8.0.0/16", "2606:4700::/32"]) == [("ipv4", "1.1.1.1")]


def test_allowlist_entries_are_normalized() -> None:
    allow = Allowlist(["  *.Corp.Example.COM.  # our domain", "", "# comment only"])
    assert allow.domains == {"corp.example.com"}
    assert values("x.corp.example.com evil.com", T.DOMAIN, allowlist=allow) == ["evil.com"]


def test_allowlist_from_file(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "allow.txt"
    path.write_text("corp.example.com\n10.0.0.0/8\n", encoding="utf-8")
    allow = Allowlist.from_file(path)
    assert allow.covers_domain("a.corp.example.com")
    assert allow.covers_ip("10.1.2.3")
    assert not allow.covers_ip("not-an-ip")


# --- Helpers ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM.", "example.com"),
        ("bücher.de", "xn--bcher-kva.de"),
        ("a..com", None),
        ("-bad.com", None),
        ("x" * 64 + ".com", None),
        ("com", None),
        ("example.invalidtld", None),
    ],
)
def test_normalize_domain(raw: str, expected: str | None) -> None:
    assert normalize_domain(raw) == expected


def test_normalize_ip() -> None:
    assert normalize_ip("8.8.8.8") == (T.IPV4, "8.8.8.8")
    assert normalize_ip("10.0.0.1") is None
    assert normalize_ip("nope") is None


# --- A realistic paste ------------------------------------------------------------------------


def test_realistic_alert() -> None:
    alert = f"""
    [ALERT] Suspicious outbound connection
    Host: WS-0142 (10.20.30.40) user CORP\\jdoe
    Process: C:\\Users\\jdoe\\AppData\\Local\\Temp\\invoice.exe (pid 4412)
    SHA256: {SHA256.upper()}
    Parent: winword.exe -> powershell.exe -enc ...
    Connections: 185.220.101.4:443, 8.8.8.8:53, 192.168.1.1:53
    Callback: hxxps://update-check[.]xyz/api/v2/beacon?id=4412
    Email from: invoices[@]billing-portal[.]co
    Attachment: invoice.zip
    """
    assert pairs(alert, allowlist=["8.8.8.8"]) == [
        ("sha256", SHA256),
        ("ipv4", "185.220.101.4"),
        ("url", "https://update-check.xyz/api/v2/beacon?id=4412"),
        ("email", "invoices@billing-portal.co"),
        ("domain", "update-check.xyz"),
        ("domain", "billing-portal.co"),
    ]
