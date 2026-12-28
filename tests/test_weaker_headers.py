"""Tests of the warning that a header is weaker than the same header of the preset."""

import logging

import pytest

from secure_configurable import (
    CSPConfigSection,
    HSTSConfigSection,
    PermissionsPolicyConfigSection,
    ReferrerPolicyConfigSection,
    SecureConfigSection,
    XFrameOptionsConfigSection,
)
from secure_configurable.weaker_headers import weaker_in

BALANCED_CSP = "default-src 'self'; font-src 'self' https: data:; script-src-attr 'none'; upgrade-insecure-requests"


@pytest.mark.parametrize(
    ("name", "old", "new"),
    [
        ("X-Frame-Options", "DENY", "DENY"),
        ("X-Frame-Options", "SAMEORIGIN", "DENY"),
        ("Referrer-Policy", "strict-origin", "no-referrer"),
        ("Strict-Transport-Security", "max-age=100; includeSubDomains", "max-age=200; includeSubDomains; preload"),
        ("Permissions-Policy", "camera=(), geolocation=(self)", "camera=(), geolocation=()"),
        (
            "Content-Security-Policy",
            BALANCED_CSP,
            "default-src 'self'; font-src 'self'; upgrade-insecure-requests; script-src-attr 'none'",
        ),
        ("Content-Security-Policy", "default-src 'self'", "default-src 'self'; report-to group"),
        ("X-Unknown", "a", "b"),
    ],
)
def test_not_weaker(name: str, old: str, new: str) -> None:
    """Equal, stronger and unknown headers give no reasons."""
    assert not weaker_in(name, old, new)


@pytest.mark.parametrize(
    ("name", "old", "new", "reason"),
    [
        ("X-Frame-Options", "DENY", "SAMEORIGIN", "'SAMEORIGIN' instead of 'DENY'"),
        ("Cross-Origin-Opener-Policy", "same-origin", "noopener-allow-popups", "instead of 'same-origin'"),
        ("Referrer-Policy", "no-referrer", "unsafe-url", "'unsafe-url' instead of 'no-referrer'"),
        ("Cross-Origin-Resource-Policy", "same-origin", "cross-origin", "'cross-origin' instead of 'same-origin'"),
        ("Strict-Transport-Security", "max-age=200", "max-age=100", "max-age is 100 instead of 200"),
        ("Strict-Transport-Security", "max-age=100; includeSubDomains", "max-age=100", "includeSubDomains is missing"),
        ("Strict-Transport-Security", "max-age=100; preload", "max-age=100", "preload is missing"),
        ("Permissions-Policy", "camera=(), geolocation=()", "camera=()", "geolocation is no longer restricted"),
        ("Permissions-Policy", "camera=()", "camera=(self)", "camera is also allowed for self"),
        ("Content-Security-Policy", BALANCED_CSP, "default-src 'self'", "upgrade-insecure-requests is no longer set"),
        ("Content-Security-Policy", BALANCED_CSP, "default-src 'self'", "script-src-attr also allows 'self'"),
        (
            "Content-Security-Policy",
            "default-src 'self'",
            "default-src 'self' https:",
            "default-src also allows https:",
        ),
        ("Content-Security-Policy", "img-src 'self'", "img-src 'self' https://cdn.example", "img-src also allows"),
    ],
)
def test_weaker(name: str, old: str, new: str, reason: str) -> None:
    """The reasons say what is weaker."""
    assert any(reason in found for found in weaker_in(name, old, new))


def test_csp_directive_that_falls_back_is_compared_with_the_effective_sources() -> None:
    """A directive that is not set uses default-src, so 'none' for it in the preset is loosened by leaving it out."""
    reasons = weaker_in("Content-Security-Policy", "default-src 'self'; object-src 'none'", "default-src 'self'")
    assert reasons == ["object-src also allows 'self'"]


def warnings_of(caplog: pytest.LogCaptureFixture) -> list[str]:
    """The messages of the warnings that were logged."""
    return [record.getMessage() for record in caplog.records if record.levelno == logging.WARNING]


def test_preset_alone_gives_no_warning(caplog: pytest.LogCaptureFixture) -> None:
    """Nothing is replaced, so nothing can be weaker."""
    with caplog.at_level(logging.WARNING):
        SecureConfigSection(preset="strict")
    assert not warnings_of(caplog)


def test_section_with_the_same_value_gives_no_warning(caplog: pytest.LogCaptureFixture) -> None:
    """Defaults of the section that equal the values of the preset are not a change."""
    with caplog.at_level(logging.WARNING):
        SecureConfigSection(preset="balanced", hsts=HSTSConfigSection(), x_frame_options=XFrameOptionsConfigSection())
    assert not warnings_of(caplog)


def test_section_with_a_stronger_value_gives_no_warning(caplog: pytest.LogCaptureFixture) -> None:
    """A stronger header is no reason for a warning."""
    with caplog.at_level(logging.WARNING):
        SecureConfigSection(
            preset="balanced",
            referrer_policy=ReferrerPolicyConfigSection(policy="no-referrer"),
            x_frame_options=XFrameOptionsConfigSection(policy="DENY"),
        )
    assert not warnings_of(caplog)


def test_removing_a_header_gives_no_warning(caplog: pytest.LogCaptureFixture) -> None:
    """'enabled = false' is explicit, so it is not a silent loss."""
    with caplog.at_level(logging.WARNING):
        SecureConfigSection(permissions_policy=PermissionsPolicyConfigSection(enabled=False))
    assert not warnings_of(caplog)


def test_default_of_a_section_that_is_weaker_than_the_strict_preset_gives_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The case that this is meant for: a section is written, and its default is weaker than the preset."""
    with caplog.at_level(logging.WARNING):
        SecureConfigSection(preset="strict", x_frame_options=XFrameOptionsConfigSection(), hsts=HSTSConfigSection())
    messages = warnings_of(caplog)
    assert len(messages) == 2
    assert any(
        "X-Frame-Options is weaker than in the preset 'strict': 'SAMEORIGIN' instead of 'DENY'" in m for m in messages
    )
    assert any("Strict-Transport-Security" in m and "max-age is 31536000 instead of 63072000" in m for m in messages)


def test_csp_that_drops_what_the_preset_has_gives_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    """A csp section with one directive gives the default policy of secure, which lacks parts of the balanced one."""
    with caplog.at_level(logging.WARNING):
        SecureConfigSection(csp=CSPConfigSection(img_src=("'self'",)))
    (message,) = warnings_of(caplog)
    assert "script-src-attr also allows 'self'" in message
    assert "upgrade-insecure-requests is no longer set" in message


def test_csp_that_only_reports_gives_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    """A report-only policy replaces the enforced one of the preset, so nothing is enforced anymore."""
    with caplog.at_level(logging.WARNING):
        SecureConfigSection(csp=CSPConfigSection(report_only=True))
    assert any("only reports violations" in message for message in warnings_of(caplog))


def test_report_only_policy_next_to_the_enforced_one_gives_no_warning(caplog: pytest.LogCaptureFixture) -> None:
    """A report-only policy that is added in custom_headers does not replace the enforced one."""
    with caplog.at_level(logging.WARNING):
        SecureConfigSection(custom_headers={"Content-Security-Policy-Report-Only": "default-src 'none'"})
    assert not warnings_of(caplog)


def test_as_secure_does_not_warn_again(caplog: pytest.LogCaptureFixture) -> None:
    """The warning is for loading the config, not for every use of it."""
    section = SecureConfigSection(preset="strict", x_frame_options=XFrameOptionsConfigSection())
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        section.as_secure()
    assert not warnings_of(caplog)
