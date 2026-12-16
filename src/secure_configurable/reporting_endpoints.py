"""ConfigSection for the Reporting-Endpoints header."""

from __future__ import annotations

from dataclasses import field
from typing import Annotated

from application_settings import attributes_doc, dataclass
from pydantic import AfterValidator, Field
from secure import CustomHeader
from secure.headers import BaseHeader

from secure_configurable.header_section_base import HeaderConfigSectionBase

HEADER_NAME = "Reporting-Endpoints"

# The name of an endpoint is a key in a structured field dictionary (RFC 9651)
_EndpointName = Annotated[str, Field(pattern=r"^[a-z*][a-z0-9_.*-]*$")]


def _check_url(url: str) -> str:
    """The URL ends up between double quotes in a structured field string, which has no room for some characters."""
    if not url.startswith(("https://", "/")) or url.startswith("//"):
        raise ValueError(f"{url!r} is not valid; use an https:// URL or a path that starts with a single '/'")
    if any(not ("!" <= char <= "~") or char in '"\\' for char in url):
        raise ValueError(f"{url!r} is not valid; it contains a space, quote, backslash or non-ASCII character")
    return url


_EndpointUrl = Annotated[str, AfterValidator(_check_url)]


@attributes_doc
@dataclass(frozen=True)
class ReportingEndpointsConfigSection(HeaderConfigSectionBase):
    """ConfigSection for the Reporting-Endpoints header, which defines the groups that browsers can send reports to.
    A group is used by name, e.g. as the report_to of the Content-Security-Policy. This is the successor of the Report-To
    header, which is not supported. See https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Reporting-Endpoints.
    """

    endpoints: dict[_EndpointName, _EndpointUrl] = field(default_factory=dict)
    """The endpoints, by group name, e.g. csp-reports = "https://example.com/csp-reports". The name consists of
    lowercase letters, digits and '_', '-', '.' or '*', and starts with a lowercase letter or '*'. The URL is an https
    URL, or a path that starts with a single '/', which is relative to the page. At least one is required if the
    header is enabled."""

    def __post_init__(self) -> None:
        if self.enabled and not self.endpoints:
            raise ValueError("at least one endpoint must be set; use enabled = false to leave out the header")

    def replaces(self, header: BaseHeader) -> bool:
        # the header is a CustomHeader, like others, so what makes it the same header is its name
        return header.header_name.lower() == HEADER_NAME.lower()

    def _build_header(self) -> CustomHeader:
        value = ", ".join(f'{name}="{url}"' for name, url in self.endpoints.items())
        return CustomHeader(HEADER_NAME, value)
