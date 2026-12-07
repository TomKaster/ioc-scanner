import pytest

from ioc_scanner.extract.refang import refang, refang_with_map


@pytest.mark.parametrize(
    ("defanged", "expected"),
    [
        ("hxxp://evil.com", "http://evil.com"),
        ("hxxps://evil.com", "https://evil.com"),
        ("HXXPS://evil.com", "https://evil.com"),
        ("hXXp://evil.com", "http://evil.com"),
        ("fxp://files.evil.com", "ftp://files.evil.com"),
        ("evil[.]com", "evil.com"),
        ("evil(.)com", "evil.com"),
        ("evil{.}com", "evil.com"),
        ("evil[ . ]com", "evil.com"),
        ("evil[dot]com", "evil.com"),
        ("evil(dot)com", "evil.com"),
        ("evil [dot] com", "evil.com"),
        ("evil[DOT]com", "evil.com"),
        ("evil\\.com", "evil.com"),
        ("user[@]evil.com", "user@evil.com"),
        ("user(@)evil.com", "user@evil.com"),
        ("user[at]evil.com", "user@evil.com"),
        ("user (at) evil.com", "user@evil.com"),
        ("http[:]//evil.com", "http://evil.com"),
        ("hxxp[:]//evil[.]com", "http://evil.com"),
        ("hxxp[://]evil[.]com", "http://evil.com"),
        ("http:[/][/]evil.com", "http://evil.com"),
        ("192.168[.]1[.]1", "192.168.1.1"),
    ],
)
def test_refang(defanged: str, expected: str) -> None:
    assert refang(defanged) == expected


def test_plain_text_is_untouched() -> None:
    text = "Nothing defanged here: http://example.com, a.b@c.com, [note] (aside) {x}."
    assert refang(text) == text


def test_words_containing_hxxp_or_at_are_untouched() -> None:
    assert refang("shxxp attack at noon [attachment]") == "shxxp attack at noon [attachment]"


def test_original_span_maps_back_to_defanged_text() -> None:
    source = "see hxxps://evil[.]example[.]com/x now"
    r = refang_with_map(source)
    start = r.text.index("https://")
    end = start + len("https://evil.example.com/x")
    assert r.text[start:end] == "https://evil.example.com/x"
    assert r.original_span(start, end) == "hxxps://evil[.]example[.]com/x"


def test_original_span_empty() -> None:
    assert refang_with_map("abc").original_span(1, 1) == ""
