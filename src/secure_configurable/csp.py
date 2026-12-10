"""ConfigSection for the Content-Security-Policy header."""

from __future__ import annotations

from dataclasses import fields
from typing import Annotated

from application_settings import attributes_doc, dataclass
from pydantic import AfterValidator, Field
from secure import ContentSecurityPolicy

from secure_configurable.header_section_base import HeaderConfigSectionBase

# Source keywords have to be written between single quotes, otherwise browsers read them as a host name
_KEYWORDS = frozenset(
    {
        "self",
        "none",
        "unsafe-inline",
        "unsafe-eval",
        "unsafe-hashes",
        "wasm-unsafe-eval",
        "strict-dynamic",
        "report-sample",
        "inline-speculation-rules",
        "trusted-types-eval",
    }
)


def _check_tokens(tokens: tuple[str, ...]) -> tuple[str, ...]:
    """Refuse values that would end the directive or the policy; secure only checks for ';' and whitespace."""
    for token in tokens:
        # a comma separates policies in a header, so it would let one policy turn into two; non-ASCII characters cannot
        # be sent in a header by all servers, and an international domain name has to be written in punycode anyway
        if not token or any(
            char in ",;" or char.isspace() or not char.isprintable() or not char.isascii() for char in token
        ):
            raise ValueError(
                f"{token!r} is not a valid value: it is empty or contains whitespace, ',' or ';', or a non-ASCII character"
            )
    return tokens


def _check_sources(sources: tuple[str, ...]) -> tuple[str, ...]:
    """Check the values of a directive that lists the sources that are allowed."""
    _check_tokens(sources)
    for source in sources:
        if source.lower() in _KEYWORDS:
            raise ValueError(f"{source!r} is read as a host name; for the keyword, write \"'{source}'\"")
        if source.lower().startswith("'nonce-"):
            raise ValueError("a nonce has to be new for every response, so it cannot be set in a config file")
    if len(sources) > 1 and any(source.lower() == "'none'" for source in sources):
        raise ValueError("'none' cannot be combined with other sources")
    return sources


_Sources = Annotated[tuple[str, ...], AfterValidator(_check_sources)]
_Uris = Annotated[tuple[str, ...], AfterValidator(_check_tokens)]
_ReportGroup = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]*$")]


@attributes_doc
@dataclass(frozen=True)
class CSPConfigSection(HeaderConfigSectionBase):  # pylint: disable=too-many-instance-attributes
    """ConfigSection for the Content-Security-Policy header.

    Each directive that lists sources is a list of strings; an empty list leaves the directive out. Write keywords
    between single quotes inside the double quotes of the string, e.g. "'self'". Sources are host names, schemes (like
    "https:" or "data:"), keywords or hashes (like "'sha256-...'"). A nonce cannot be configured, because it has to be
    new for every response.

    The defaults are the default policy of secure: they allow resources from the same origin only and no plugins.
    A directive that you do not set keeps its default. If a directive is not set at all, the browser falls back on
    default-src for it, where that applies. See https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP and
    https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html.
    """

    default_src: _Sources = ("'self'",)
    """Fallback for the fetch directives that are not set. Default: ["'self'"]."""

    script_src: _Sources = ("'self'",)
    """Sources of JavaScript and WebAssembly. Default: ["'self'"]."""

    style_src: _Sources = ("'self'",)
    """Sources of stylesheets. Default: ["'self'"]."""

    object_src: _Sources = ("'none'",)
    """Sources of plugins such as <object> and <embed>. Default: ["'none'"]."""

    base_uri: _Sources = ("'self'",)
    """Sources for the URL of the <base> element. Default: ["'self'"]."""

    frame_ancestors: _Sources = ("'self'",)
    """Sources that are allowed to embed the page in a frame. Default: ["'self'"]."""

    form_action: _Sources = ("'self'",)
    """Sources that forms may be submitted to. Default: ["'self'"]."""

    child_src: _Sources = ()
    """Sources of web workers and nested browsing contexts. Default: [], i.e., not set."""

    connect_src: _Sources = ()
    """Sources that scripts may connect to, with e.g. fetch, XHR or WebSocket. Default: [], i.e., not set."""

    font_src: _Sources = ()
    """Sources of fonts. Default: [], i.e., not set."""

    frame_src: _Sources = ()
    """Sources of frames and iframes. Default: [], i.e., not set."""

    img_src: _Sources = ()
    """Sources of images and favicons. Default: [], i.e., not set."""

    manifest_src: _Sources = ()
    """Sources of application manifests. Default: [], i.e., not set."""

    media_src: _Sources = ()
    """Sources of audio, video and tracks. Default: [], i.e., not set."""

    script_src_attr: _Sources = ()
    """Sources of inline event handlers; use ["'none'"] to forbid them. Default: [], i.e., not set."""

    script_src_elem: _Sources = ()
    """Sources of <script> elements. Default: [], i.e., not set."""

    style_src_attr: _Sources = ()
    """Sources of inline styles on elements. Default: [], i.e., not set."""

    style_src_elem: _Sources = ()
    """Sources of <style> and stylesheet <link> elements. Default: [], i.e., not set."""

    worker_src: _Sources = ()
    """Sources of Worker, SharedWorker and ServiceWorker scripts. Default: [], i.e., not set."""

    upgrade_insecure_requests: bool = False
    """Whether or not browsers upgrade requests for http URLs to https. Default: False."""

    report_uri: _Uris = ()
    """URLs to send violation reports to. Deprecated, but it is still the only way for browsers that do not support
    report_to. Browsers that support report_to ignore this. Default: [], i.e., not set."""

    report_to: _ReportGroup = ""
    """Name of the reporting endpoint group to send violation reports to; the group itself has to be defined with a
    Reporting-Endpoints header, see ReportingEndpointsConfigSection. Default: '', i.e., not set."""

    report_only: bool = False
    """Whether or not to only report violations and not enforce the policy, by using the header
    Content-Security-Policy-Report-Only. Default: False."""

    def __post_init__(self) -> None:
        if not (self._directives_with_sources() or self.upgrade_insecure_requests or self.report_to):
            # secure would silently fall back to its default policy
            raise ValueError("at least one directive must be set; use enabled = false to leave out the header")

    def _directives_with_sources(self) -> dict[str, tuple[str, ...]]:
        """The directives that have a list of values, by their name in the header."""
        return {
            field.name.replace("_", "-"): value
            for field in fields(self)
            if isinstance(value := getattr(self, field.name), tuple) and value
        }

    def _build_header(self) -> ContentSecurityPolicy:
        header = ContentSecurityPolicy()
        for directive, values in self._directives_with_sources().items():
            header.custom_directive(directive, *values)
        if self.upgrade_insecure_requests:
            header.upgrade_insecure_requests()
        if self.report_to:
            header.report_to(self.report_to)
        if self.report_only:
            header.report_only()
        return header
