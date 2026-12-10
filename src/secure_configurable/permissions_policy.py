"""ConfigSection for the Permissions-Policy header."""

from __future__ import annotations

import inspect
import logging
from dataclasses import field
from typing import Annotated

from application_settings import attributes_doc, dataclass
from pydantic import Field
from secure import PermissionsPolicy

from secure_configurable.header_section_base import HeaderConfigSectionBase

logger = logging.getLogger(__name__)

_FeatureName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]*$")]
_ALLOWLIST_KEYWORDS = ("self", "src", "*")
# secure has a method per feature, named like the feature but with underscores; these are the other public methods
_NON_FEATURE_METHODS = frozenset({"add_directive", "directive", "value", "set", "clear"})
KNOWN_FEATURES = frozenset(
    name.replace("_", "-")
    for name, _ in inspect.getmembers(PermissionsPolicy, inspect.isfunction)
    if not name.startswith("_") and name not in _NON_FEATURE_METHODS
)
"""The features that the installed version of secure knows; a feature that is not in here is still accepted."""


def _check_allowlist(feature: str, allowlist: tuple[str, ...]) -> None:
    """Refuse allowlist entries that secure would pass on in a form that browsers do not understand."""
    for entry in allowlist:
        is_origin = (
            entry.startswith(("http://", "https://"))
            and entry.isascii()  # an international domain name has to be written in punycode
            and not any(char in " \t\r\n\"',;" for char in entry)
        )
        if entry not in _ALLOWLIST_KEYWORDS and not is_origin:
            raise ValueError(
                f"{feature}: {entry!r} is not valid; use 'self', 'src', '*' or an origin like 'https://example.com'"
            )
    if "*" in allowlist and len(allowlist) > 1:
        raise ValueError(f"{feature}: '*' cannot be combined with other values")


@attributes_doc
@dataclass(frozen=True)
class PermissionsPolicyConfigSection(HeaderConfigSectionBase):
    """ConfigSection for the Permissions-Policy header, which restricts the browser features that the page and the
    frames in it may use. See https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy
    for the features that browsers know."""

    features: dict[_FeatureName, tuple[str, ...]] = field(
        default_factory=lambda: {"geolocation": (), "microphone": (), "camera": ()}
    )
    """The features to restrict, each with the list of origins that may use it: [] for no one, ["self"] for the
    origin of the page, ["*"] for everyone and origins like "https://example.com" for those origins; "src" is also
    possible, in the allow attribute of an iframe. Features that you do not list are not restricted by this header.
    Setting this replaces the default as a whole. Default: geolocation, microphone and camera, each with []."""

    def __post_init__(self) -> None:
        if not self.features:
            # secure would silently fall back to its default
            raise ValueError("at least one feature must be set; use enabled = false to leave out the header")
        for feature, allowlist in self.features.items():
            _check_allowlist(feature, allowlist)
            if feature not in KNOWN_FEATURES:
                logger.warning(
                    "Permissions-Policy feature '%s' is not known to the installed version of secure; "
                    "browsers ignore features that they do not know, so check the spelling.",
                    feature,
                )

    def _build_header(self) -> PermissionsPolicy:
        header = PermissionsPolicy()
        for feature, allowlist in self.features.items():
            header.directive(feature, *allowlist)
        return header
