"""Tests for the ConfigSections of the simple headers: the header that each one produces, and its validation."""

from typing import Any

import pytest
from pydantic import ValidationError
from secure import Secure
from secure.headers import BaseHeader

from secure_configurable.simple_headers import (
    CacheControlConfigSection,
    CrossOriginEmbedderPolicyConfigSection,
    CrossOriginOpenerPolicyConfigSection,
    CrossOriginResourcePolicyConfigSection,
    HeaderConfigSectionBase,
    HSTSConfigSection,
    ReferrerPolicyConfigSection,
    XContentTypeOptionsConfigSection,
    XFrameOptionsConfigSection,
)

ALL_SECTIONS: list[type[HeaderConfigSectionBase]] = [
    HSTSConfigSection,
    ReferrerPolicyConfigSection,
    XFrameOptionsConfigSection,
    XContentTypeOptionsConfigSection,
    CrossOriginOpenerPolicyConfigSection,
    CrossOriginResourcePolicyConfigSection,
    CrossOriginEmbedderPolicyConfigSection,
    CacheControlConfigSection,
]


def emitted(header: BaseHeader | None) -> str:
    """The 'Name: value' line that secure would set for this header."""
    assert header is not None
    secure = Secure()
    secure.headers_list.append(header)
    return str(secure)


@pytest.mark.parametrize(
    "section, expected",
    [
        (HSTSConfigSection, "Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        (ReferrerPolicyConfigSection, "Referrer-Policy: strict-origin-when-cross-origin"),
        (XFrameOptionsConfigSection, "X-Frame-Options: SAMEORIGIN"),
        (XContentTypeOptionsConfigSection, "X-Content-Type-Options: nosniff"),
        (CrossOriginOpenerPolicyConfigSection, "Cross-Origin-Opener-Policy: same-origin"),
        (CrossOriginResourcePolicyConfigSection, "Cross-Origin-Resource-Policy: same-origin"),
        (CrossOriginEmbedderPolicyConfigSection, "Cross-Origin-Embedder-Policy: require-corp"),
        (CacheControlConfigSection, "Cache-Control: no-store, max-age=0"),
    ],
)
def test_defaults(section: type[HeaderConfigSectionBase], expected: str) -> None:
    """A section without parameters gives the documented default header."""
    assert emitted(section().as_secure_header()) == expected


@pytest.mark.parametrize("section", ALL_SECTIONS)
def test_disabled_gives_no_header(section: type[HeaderConfigSectionBase]) -> None:
    """With enabled = False, the section leaves the header out."""
    assert section(enabled=False).as_secure_header() is None


@pytest.mark.parametrize(
    "section, parameters, expected",
    [
        (ReferrerPolicyConfigSection, {"policy": "no-referrer"}, "Referrer-Policy: no-referrer"),
        (XFrameOptionsConfigSection, {"policy": "DENY"}, "X-Frame-Options: DENY"),
        (
            CrossOriginOpenerPolicyConfigSection,
            {"policy": "noopener-allow-popups"},
            "Cross-Origin-Opener-Policy: noopener-allow-popups",
        ),
        (CrossOriginResourcePolicyConfigSection, {"policy": "same-site"}, "Cross-Origin-Resource-Policy: same-site"),
        (
            CrossOriginEmbedderPolicyConfigSection,
            {"policy": "credentialless"},
            "Cross-Origin-Embedder-Policy: credentialless",
        ),
    ],
)
def test_policy_values(section: type[HeaderConfigSectionBase], parameters: dict[str, Any], expected: str) -> None:
    """The policy parameter ends up in the header."""
    assert emitted(section(**parameters).as_secure_header()) == expected


@pytest.mark.parametrize(
    "section",
    [
        ReferrerPolicyConfigSection,
        XFrameOptionsConfigSection,
        CrossOriginOpenerPolicyConfigSection,
        CrossOriginResourcePolicyConfigSection,
        CrossOriginEmbedderPolicyConfigSection,
    ],
)
def test_unknown_policy_is_refused(section: type[HeaderConfigSectionBase]) -> None:
    """secure itself would pass on any text, so a typo in the config file must fail when loading."""
    with pytest.raises(ValidationError):
        section(policy="no-such-policy")


@pytest.mark.parametrize(
    "parameters, expected",
    [
        ({"max_age": 600}, "max-age=600; includeSubDomains"),
        ({"include_subdomains": False}, "max-age=31536000"),
        ({"max_age": 0, "include_subdomains": False}, "max-age=0"),
        ({"preload": True}, "max-age=31536000; includeSubDomains; preload"),
        ({"max_age": 63072000, "preload": True}, "max-age=63072000; includeSubDomains; preload"),
    ],
)
def test_hsts(parameters: dict[str, Any], expected: str) -> None:
    """HSTS directives follow the parameters."""
    assert emitted(HSTSConfigSection(**parameters).as_secure_header()) == f"Strict-Transport-Security: {expected}"


@pytest.mark.parametrize(
    "parameters",
    [
        {"preload": True, "include_subdomains": False},  # secure would silently add includeSubDomains
        {"preload": True, "max_age": 600},
        {"max_age": -1},
    ],
)
def test_hsts_invalid(parameters: dict[str, Any]) -> None:
    """Combinations that browsers reject for preloading, and negative ages, are refused."""
    with pytest.raises((ValueError, ValidationError)):
        HSTSConfigSection(**parameters)


@pytest.mark.parametrize(
    "parameters, expected",
    [
        ({"max_age": -1}, "no-store"),
        ({"no_store": False, "max_age": 600, "public": True}, "public, max-age=600"),
        ({"no_store": False, "private": True, "max_age": -1}, "private"),
        ({"no_store": False, "no_cache": True, "max_age": -1, "must_revalidate": True}, "no-cache, must-revalidate"),
        (
            {"no_store": False, "max_age": 31536000, "immutable": True, "public": True},
            "public, max-age=31536000, immutable",
        ),
        (
            {
                "no_store": False,
                "max_age": 60,
                "s_maxage": 120,
                "stale_while_revalidate": 30,
                "stale_if_error": 300,
            },
            "max-age=60, s-maxage=120, stale-while-revalidate=30, stale-if-error=300",
        ),
        ({"no_store": False, "max_age": 0}, "max-age=0"),
    ],
)
def test_cache_control(parameters: dict[str, Any], expected: str) -> None:
    """Cache-Control directives follow the parameters; negative numbers are left out."""
    assert emitted(CacheControlConfigSection(**parameters).as_secure_header()) == f"Cache-Control: {expected}"


def test_cache_control_all_directives() -> None:
    """Every directive can be set, and none gets lost."""
    section = CacheControlConfigSection(
        no_store=True,
        no_cache=True,
        public=True,
        max_age=1,
        s_maxage=2,
        stale_while_revalidate=3,
        stale_if_error=4,
        must_revalidate=True,
        proxy_revalidate=True,
        immutable=True,
        no_transform=True,
        must_understand=True,
    )
    value = emitted(section.as_secure_header()).removeprefix("Cache-Control: ")
    assert set(value.split(", ")) == {
        "no-store",
        "no-cache",
        "public",
        "max-age=1",
        "s-maxage=2",
        "stale-while-revalidate=3",
        "stale-if-error=4",
        "must-revalidate",
        "proxy-revalidate",
        "immutable",
        "no-transform",
        "must-understand",
    }


@pytest.mark.parametrize(
    "parameters",
    [
        {"public": True, "private": True},
        {"no_store": False, "max_age": -1},  # secure would silently fall back to 'no-store, max-age=0'
        {"max_age": -2},
    ],
)
def test_cache_control_invalid(parameters: dict[str, Any]) -> None:
    """Contradicting or empty directive sets are refused."""
    with pytest.raises((ValueError, ValidationError)):
        CacheControlConfigSection(**parameters)
