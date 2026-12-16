"""Tests for the CSPConfigSection: the header that it produces, and its validation."""

from typing import Any

import pytest
from pydantic import ValidationError
from secure import ContentSecurityPolicy

from secure_configurable.csp import CSPConfigSection

from .helpers import emitted

NAME = "Content-Security-Policy"


def test_default_is_the_default_of_secure() -> None:
    """If secure changes its default policy, then we want to know."""
    assert emitted(CSPConfigSection().as_secure_header()) == f"{NAME}: {ContentSecurityPolicy().header_value}"


def test_disabled_gives_no_header() -> None:
    """With enabled = False, the section leaves the header out."""
    assert CSPConfigSection(enabled=False).as_secure_header() is None


@pytest.mark.parametrize(
    "parameters, expected",
    [
        # a directive that is added to the defaults
        (
            {"img_src": ("'self'", "data:")},
            "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'self'; form-action 'self'; img-src 'self' data:",
        ),
        # an empty list leaves a directive out, also a default one
        (
            {"style_src": ()},
            "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'self'; form-action 'self'",
        ),
        # a default that is replaced keeps its place
        (
            {"script_src": ("'self'", "https://cdn.example.com", "'sha256-abc123+/=='")},
            "default-src 'self'; script-src 'self' https://cdn.example.com 'sha256-abc123+/=='; style-src 'self'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'",
        ),
        (
            {
                "default_src": ("'none'",),
                "style_src": (),
                "script_src": (),
                "object_src": (),
                "base_uri": (),
                "frame_ancestors": (),
                "form_action": (),
                "script_src_attr": ("'none'",),
                "worker_src": ("'self'",),
            },
            "default-src 'none'; script-src-attr 'none'; worker-src 'self'",
        ),
    ],
)
def test_directives(parameters: dict[str, Any], expected: str) -> None:
    """Directives follow the parameters."""
    assert emitted(CSPConfigSection(**parameters).as_secure_header()) == f"{NAME}: {expected}"


def test_all_other_directives_have_the_name_of_their_parameter() -> None:
    """The directive name is derived from the parameter name, so check all of them."""
    names = [
        "child-src",
        "connect-src",
        "font-src",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "script-src-attr",
        "script-src-elem",
        "style-src-attr",
        "style-src-elem",
        "worker-src",
    ]
    parameters: dict[str, Any] = {name.replace("-", "_"): ("'self'",) for name in names}
    value = emitted(CSPConfigSection(**parameters).as_secure_header()).removeprefix(f"{NAME}: ")
    assert set(value.split("; ")) >= {f"{name} 'self'" for name in names}


def test_valueless_and_reporting_directives() -> None:
    """upgrade-insecure-requests has no value; reporting has groups and URLs."""
    section = CSPConfigSection(
        default_src=("'none'",),
        script_src=(),
        style_src=(),
        object_src=(),
        base_uri=(),
        frame_ancestors=(),
        form_action=(),
        upgrade_insecure_requests=True,
        report_uri=("https://example.com/csp-reports",),
        report_to="csp-group",
    )
    assert emitted(section.as_secure_header()) == (
        f"{NAME}: default-src 'none'; report-uri https://example.com/csp-reports; "
        "upgrade-insecure-requests; report-to csp-group"
    )


def test_report_only() -> None:
    """The report-only header has another name."""
    header = emitted(CSPConfigSection(report_only=True).as_secure_header())
    assert header.startswith("Content-Security-Policy-Report-Only: default-src 'self'; ")


def test_only_valueless_directive_is_enough() -> None:
    """A policy of only upgrade-insecure-requests is a policy."""
    nothing: dict[str, Any] = {
        name: ()
        for name in (
            "default_src",
            "script_src",
            "style_src",
            "object_src",
            "base_uri",
            "frame_ancestors",
            "form_action",
        )
    }
    assert emitted(CSPConfigSection(**nothing, upgrade_insecure_requests=True).as_secure_header()) == (
        f"{NAME}: upgrade-insecure-requests"
    )


@pytest.mark.parametrize(
    "source",
    [
        "self",
        "none",
        "unsafe-inline",
        "unsafe-eval",
        "strict-dynamic",
        "SELF",
        "'nonce-abc123'",
        "'NONCE-abc123'",
        "https://a.example.com; script-src *",  # would add a directive
        "https://a.example.com, default-src *",  # would add a policy
        "a b",
        "a,b",  # secure does not refuse a comma, which separates policies
        "\u65e5\u672c.example.com",  # not all servers can send this; punycode is the way
        "caf\u00e9.example.com",
        "a;b",
        "a\nb",
        "",
    ],
)
def test_invalid_sources(source: str) -> None:
    """Values that browsers misread, or that would let the policy get extra directives, are refused."""
    with pytest.raises(ValidationError):
        CSPConfigSection(script_src=(source,))


@pytest.mark.parametrize("sources", [("'none'", "'self'"), ("https://a.example.com", "'NONE'")])
def test_none_cannot_be_combined(sources: tuple[str, ...]) -> None:
    """'none' only makes sense on its own."""
    with pytest.raises(ValidationError):
        CSPConfigSection(img_src=sources)


@pytest.mark.parametrize(
    "parameters",
    [
        {"report_uri": ("https://a.example.com/x, default-src *",)},
        {"report_to": "a b"},
        {"report_to": "a;b"},
    ],
)
def test_invalid_reporting(parameters: dict[str, Any]) -> None:
    """Reporting values cannot contain what ends a directive or a policy."""
    with pytest.raises(ValidationError):
        CSPConfigSection(**parameters)


def test_policy_without_directives_is_refused() -> None:
    """secure would silently fall back to its default policy, which is not what was asked for."""
    nothing: dict[str, Any] = {
        name: ()
        for name in (
            "default_src",
            "script_src",
            "style_src",
            "object_src",
            "base_uri",
            "frame_ancestors",
            "form_action",
        )
    }
    with pytest.raises(ValueError, match="at least one directive"):
        CSPConfigSection(**nothing)
