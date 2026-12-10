"""Tests for the ReportingEndpointsConfigSection: the header that it produces, and its validation."""

from typing import Any

import pytest
from pydantic import ValidationError
from secure import DEFAULT_ALLOWED_HEADERS, CustomHeader, Secure

from secure_configurable.reporting_endpoints import HEADER_NAME, ReportingEndpointsConfigSection

from .helpers import emitted

NAME = "Reporting-Endpoints"


def test_disabled_gives_no_header() -> None:
    """With enabled = False, the section leaves the header out; it then needs no endpoints."""
    assert ReportingEndpointsConfigSection(enabled=False).as_secure_header() is None


@pytest.mark.parametrize(
    "endpoints, expected",
    [
        ({"csp": "https://example.com/csp-reports"}, 'csp="https://example.com/csp-reports"'),
        ({"csp": "/csp-reports"}, 'csp="/csp-reports"'),
        (
            {"csp-group": "https://example.com/csp?a=1,2", "default": "https://example.com/other"},
            'csp-group="https://example.com/csp?a=1,2", default="https://example.com/other"',
        ),
        ({"a_b.c*-1": "https://e.com"}, 'a_b.c*-1="https://e.com"'),
        ({"*": "https://e.com"}, '*="https://e.com"'),
    ],
)
def test_endpoints(endpoints: dict[str, str], expected: str) -> None:
    """The endpoints end up in the header as a structured field dictionary, in the order given."""
    assert emitted(ReportingEndpointsConfigSection(endpoints=endpoints).as_secure_header()) == f"{NAME}: {expected}"


@pytest.mark.parametrize(
    "endpoints",
    [
        {"CSP": "https://example.com"},
        {"1csp": "https://example.com"},
        {"csp group": "https://example.com"},
        {"csp=1": "https://example.com"},
        {"": "https://example.com"},
        {"csp": "http://example.com"},
        {"csp": "example.com/csp"},
        {"csp": "//example.com/csp"},
        {"csp": ""},
        {"csp": 'https://example.com/"x'},
        {"csp": "https://example.com/\\x"},
        {"csp": "https://example.com/a b"},
        {"csp": "https://example.com/\n"},
        {"csp": "https://example.com/\u00e9"},
        {"csp": 'https://example.com/", other="https://evil.example'},
    ],
)
def test_invalid_endpoints(endpoints: dict[str, Any]) -> None:
    """Names and URLs that do not fit a structured field dictionary, or that would add an endpoint, are refused."""
    with pytest.raises(ValidationError):
        ReportingEndpointsConfigSection(endpoints=endpoints)


def test_header_without_endpoints_is_refused() -> None:
    """An enabled header without endpoints has no use."""
    with pytest.raises(ValueError, match="at least one endpoint"):
        ReportingEndpointsConfigSection()


def test_secure_allowlist() -> None:
    """The default allowlist of secure refuses this header, so whoever applies that has to extend it."""
    header = ReportingEndpointsConfigSection(endpoints={"csp": "https://example.com/r"}).as_secure_header()
    assert isinstance(header, CustomHeader)
    assert str(Secure(custom=[header]).validate_and_normalize_headers()) == f'{NAME}: csp="https://example.com/r"'
    with pytest.raises(ValueError, match="not in allowlist"):
        Secure(custom=[header]).allowlist_headers()
    allowed = DEFAULT_ALLOWED_HEADERS | {HEADER_NAME.lower()}
    assert str(Secure(custom=[header]).allowlist_headers(allowed=allowed)) == f'{NAME}: csp="https://example.com/r"'
