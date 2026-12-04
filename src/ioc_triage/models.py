"""Core data models. M1 defines ``Indicator``; the rest of the model set arrives with M2+."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class IndicatorType(StrEnum):
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"


class Indicator(BaseModel):
    """One indicator of compromise found in input text.

    ``value`` is normalized (hashes and domains lowercased, domains IDNA-encoded with no
    trailing dot, URLs refanged with the full path, query and fragment kept). ``original`` is the
    text as it appeared, possibly defanged. ``derived_from`` holds the value of the indicator this
    one was derived from (an email's domain, a URL's host), or ``None`` for direct indicators.
    """

    model_config = ConfigDict(frozen=True)

    type: IndicatorType
    value: str
    original: str
    derived_from: str | None = None

    @property
    def key(self) -> tuple[IndicatorType, str]:
        return (self.type, self.value)
