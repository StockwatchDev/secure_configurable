"""ConfigSection for secure: a preset, with the possibility to replace or remove its headers."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import field, fields
from typing import Annotated, Literal

from application_settings import ConfigSectionBase, attributes_doc, dataclass
from pydantic import AfterValidator, Field
from secure import CustomHeader, Preset, Secure
from secure.headers import BaseHeader

from secure_configurable.csp import CSPConfigSection
from secure_configurable.header_section_base import HeaderConfigSectionBase
from secure_configurable.permissions_policy import PermissionsPolicyConfigSection
from secure_configurable.reporting_endpoints import ReportingEndpointsConfigSection
from secure_configurable.simple_headers import (
    CacheControlConfigSection,
    CrossOriginEmbedderPolicyConfigSection,
    CrossOriginOpenerPolicyConfigSection,
    CrossOriginResourcePolicyConfigSection,
    HSTSConfigSection,
    ReferrerPolicyConfigSection,
    XContentTypeOptionsConfigSection,
    XFrameOptionsConfigSection,
)
from secure_configurable.weaker_headers import weaker_in


def _replace_or_append(
    headers: list[BaseHeader], new_header: BaseHeader | None, is_replaced: Callable[[BaseHeader], bool]
) -> None:
    """Put new_header in the place of the first header that it replaces, or at the end if there is none;
    if new_header is None, then remove the header that is replaced."""
    index = next((i for i, header in enumerate(headers) if is_replaced(header)), None)
    if index is None:
        if new_header is not None:
            headers.append(new_header)
    elif new_header is None:
        del headers[index]
    else:
        headers[index] = new_header


logger = logging.getLogger(__name__)

# An HTTP header name is a token (RFC 9110). Not all versions of secure check names and values well enough: older ones
# accept names with spaces and values with line breaks, which would let a value add headers to the response.
_HeaderName = Annotated[str, Field(pattern=r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")]


def _check_header_value(value: str) -> str:
    """A header value may contain a tab, but no other control characters; ASGI servers send it as latin-1."""
    if any((ord(char) < 0x20 and char != "\t") or ord(char) == 0x7F for char in value):
        raise ValueError("a header value cannot contain control characters, such as line breaks")
    try:
        value.encode("latin-1")
    except UnicodeEncodeError as error:
        raise ValueError("a header value can only contain latin-1 characters") from error
    return value


_HeaderValue = Annotated[str, AfterValidator(_check_header_value)]


def _has_name(name: str) -> Callable[[BaseHeader], bool]:
    return lambda header: header.header_name.lower() == name.lower()


@attributes_doc
@dataclass(frozen=True)
class SecureConfigSection(ConfigSectionBase):  # pylint: disable=too-many-instance-attributes
    """ConfigSection for secure: the HTTP security headers to set on responses.

    The headers start as those of the preset. A section of a header that is present in the config file replaces that
    header of the preset as a whole, with the defaults of that section and not those of the preset; a section with
    'enabled = false' removes the header. Headers that you do not configure stay as they are in the preset.
    """

    preset: Literal["basic", "balanced", "strict"] = "balanced"
    """The starting point: the headers of this preset of secure. 'balanced' is a practical default for many
    applications, 'basic' is compatible with Helmet and 'strict' is tighter and more isolated. Default: 'balanced'."""

    csp: CSPConfigSection | None = None
    """Replaces the Content-Security-Policy of the preset."""

    hsts: HSTSConfigSection | None = None
    """Replaces the Strict-Transport-Security of the preset."""

    permissions_policy: PermissionsPolicyConfigSection | None = None
    """Replaces the Permissions-Policy of the preset."""

    referrer_policy: ReferrerPolicyConfigSection | None = None
    """Replaces the Referrer-Policy of the preset."""

    x_frame_options: XFrameOptionsConfigSection | None = None
    """Replaces the X-Frame-Options of the preset."""

    x_content_type_options: XContentTypeOptionsConfigSection | None = None
    """Replaces the X-Content-Type-Options of the preset."""

    cross_origin_opener_policy: CrossOriginOpenerPolicyConfigSection | None = None
    """Replaces the Cross-Origin-Opener-Policy of the preset."""

    cross_origin_resource_policy: CrossOriginResourcePolicyConfigSection | None = None
    """Replaces the Cross-Origin-Resource-Policy of the preset."""

    cross_origin_embedder_policy: CrossOriginEmbedderPolicyConfigSection | None = None
    """Replaces the Cross-Origin-Embedder-Policy of the preset."""

    cache_control: CacheControlConfigSection | None = None
    """Replaces the Cache-Control of the preset."""

    reporting_endpoints: ReportingEndpointsConfigSection | None = None
    """Sets the Reporting-Endpoints header, which defines the groups that reports can be sent to."""

    custom_headers: dict[_HeaderName, _HeaderValue] = field(default_factory=dict)
    """Other headers to set, as name = value. A header of the preset with the same name is replaced. For a header
    that has a section, use that section. Default: {}, i.e., none."""

    def __post_init__(self) -> None:
        if self.csp and self.csp.enabled and (group := self.csp.report_to):
            endpoints = self.reporting_endpoints
            if endpoints is None or not endpoints.enabled or group not in endpoints.endpoints:
                raise ValueError(
                    f"csp.report_to refers to the group '{group}', which is not defined in reporting_endpoints"
                )
        self._check_custom_headers()
        # fail when loading the config instead of when it is applied
        self._warn_if_weaker(self.as_secure())

    def _check_custom_headers(self) -> None:
        """Header names are not case sensitive, so one name must not be there twice. A header that has a section in the
        config is not set with custom_headers: it is unclear which one is meant, and one would silently win."""
        custom_names = {name.lower() for name in self.custom_headers}
        if len(custom_names) != len(self.custom_headers):
            raise ValueError("custom_headers has a header name more than once, with names that differ in case")
        for section in self._header_sections():
            if section.header_name.lower() in custom_names:
                raise ValueError(
                    f"{section.header_name} is set in custom_headers and has a section; use only the section"
                )

    def _warn_if_weaker(self, secure: Secure) -> None:
        """Log a warning for each header that is weaker than the same header of the preset. Removing a header with
        'enabled = false' is a choice that is clear from the file, so that gives no warning."""
        from_preset = {
            h.header_name.lower(): h.header_value for h in Secure.from_preset(Preset(self.preset)).headers_list
        }
        now = {header.header_name.lower(): header.header_value for header in secure.headers_list}
        for header in secure.headers_list:
            name = header.header_name.lower()
            enforced = name.removesuffix("-report-only")
            reasons: list[str] = []
            if name in from_preset and from_preset[name] != header.header_value:
                reasons = weaker_in(name, from_preset[name], header.header_value)
            elif name != enforced and enforced in from_preset and enforced not in now:
                reasons = ["it only reports violations and does not enforce the policy"]
                reasons += weaker_in(enforced, from_preset[enforced], header.header_value)
            if reasons:
                logger.warning(
                    "%s is weaker than in the preset '%s': %s. A section replaces the header of the preset as a "
                    "whole, so check that this is what you want.",
                    header.header_name,
                    self.preset,
                    "; ".join(reasons),
                )

    def _header_sections(self) -> list[HeaderConfigSectionBase]:
        """The sections of headers that are present, in the order that they are declared."""
        return [
            section
            for section_field in fields(self)
            if isinstance(section := getattr(self, section_field.name), HeaderConfigSectionBase)
        ]

    def as_secure(self) -> Secure:
        """Create the Secure object that sets the configured headers."""
        headers = list(Secure.from_preset(Preset(self.preset)).headers_list)
        for name, value in self.custom_headers.items():
            _replace_or_append(headers, CustomHeader(name, value), _has_name(name))
        for section in self._header_sections():
            _replace_or_append(headers, section.as_secure_header(), section.replaces)

        names = [header.header_name.lower() for header in headers]
        if duplicates := sorted({name for name in names if names.count(name) > 1}):
            raise ValueError(f"header(s) set more than once: {duplicates}")
        secure = Secure()
        secure.headers_list = headers
        return secure
