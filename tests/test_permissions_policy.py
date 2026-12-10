"""Tests for the PermissionsPolicyConfigSection: the header that it produces, and its validation."""

import logging
from typing import Any

import pytest
from pydantic import ValidationError
from secure import PermissionsPolicy

from secure_configurable.permissions_policy import KNOWN_FEATURES, PermissionsPolicyConfigSection

from .helpers import emitted

NAME = "Permissions-Policy"


def test_default_is_the_default_of_secure() -> None:
    """If secure changes its default, then we want to know."""
    assert (
        emitted(PermissionsPolicyConfigSection().as_secure_header()) == f"{NAME}: {PermissionsPolicy().header_value}"
    )


def test_disabled_gives_no_header() -> None:
    """With enabled = False, the section leaves the header out."""
    assert PermissionsPolicyConfigSection(enabled=False).as_secure_header() is None


@pytest.mark.parametrize(
    "features, expected",
    [
        ({"camera": ()}, "camera=()"),
        ({"camera": ("self",)}, "camera=(self)"),
        ({"fullscreen": ("*",)}, "fullscreen=*"),
        ({"payment": ("self", "https://pay.example.com")}, 'payment=(self "https://pay.example.com")'),
        ({"autoplay": ("src",)}, "autoplay=(src)"),
        ({"geolocation": (), "camera": ("self",)}, "geolocation=(), camera=(self)"),
        ({"some-new-feature": ()}, "some-new-feature=()"),
    ],
)
def test_features(features: dict[str, tuple[str, ...]], expected: str) -> None:
    """Features follow the parameters, in the order given, also those that secure has no method for."""
    assert emitted(PermissionsPolicyConfigSection(features=features).as_secure_header()) == f"{NAME}: {expected}"


@pytest.mark.parametrize(
    "features",
    [
        {"Camera": ()},
        {"web_share": ()},
        {"camera=()": ()},
        {"camera": ("example.com",)},
        {"camera": ("'self'",)},
        {"camera": ("none",)},
        {"camera": ("*", "self")},
        {"camera": ("https://a.example.com, geolocation=*",)},
        {"camera": ('https://a.example.com"',)},
        {"camera": ("https://a b",)},
        {"camera": ("https://\u65e5\u672c.example.com",)},
    ],
)
def test_invalid_features(features: dict[str, Any]) -> None:
    """Names that are not feature names and allowlist entries that browsers misread are refused."""
    with pytest.raises((ValueError, ValidationError)):
        PermissionsPolicyConfigSection(features=features)


def test_known_features() -> None:
    """The known features are those of secure, and secure accepts each of them."""
    assert {"camera", "geolocation", "web-share", "picture-in-picture"} <= KNOWN_FEATURES
    assert not KNOWN_FEATURES & {"directive", "add-directive", "value", "set", "clear"}
    assert len(KNOWN_FEATURES) > 40
    for feature in KNOWN_FEATURES:
        assert getattr(PermissionsPolicy(), feature.replace("-", "_"))("self").header_value == f"{feature}=(self)"


def test_unknown_feature_gives_a_warning_but_is_accepted(caplog: pytest.LogCaptureFixture) -> None:
    """A feature that secure does not know may be new, or misspelled: warn about it, but do not refuse it."""
    with caplog.at_level(logging.WARNING):
        section = PermissionsPolicyConfigSection(features={"camera": (), "geolocaton": ()})
    assert [record.getMessage().split("'")[1] for record in caplog.records] == ["geolocaton"]
    assert emitted(section.as_secure_header()) == f"{NAME}: camera=(), geolocaton=()"


def test_known_features_give_no_warning(caplog: pytest.LogCaptureFixture) -> None:
    """The default features are known."""
    with caplog.at_level(logging.WARNING):
        PermissionsPolicyConfigSection()
    assert not caplog.records


def test_header_without_features_is_refused() -> None:
    """secure would silently fall back to its default, which is not what was asked for."""
    with pytest.raises(ValueError, match="at least one feature"):
        PermissionsPolicyConfigSection(features={})
