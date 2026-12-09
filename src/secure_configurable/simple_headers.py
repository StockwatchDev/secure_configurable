"""ConfigSections for the security headers that have only a few options.

A ConfigSection that is present in a config file replaces the header of the secure preset as a whole; with
'enabled = false' the header is left out altogether.
"""

from __future__ import annotations

from abc import abstractmethod
from typing import Annotated, Literal

from application_settings import ConfigSectionBase, attributes_doc, dataclass
from pydantic import Field
from secure import (
    CacheControl,
    CrossOriginEmbedderPolicy,
    CrossOriginOpenerPolicy,
    CrossOriginResourcePolicy,
    ReferrerPolicy,
    StrictTransportSecurity,
    XContentTypeOptions,
    XFrameOptions,
)
from secure.headers import BaseHeader

_ONE_YEAR_IN_SECONDS = 31_536_000
_NonNegativeInt = Annotated[int, Field(ge=0)]
# A negative number means 'not set' for the optional numeric directives, as in uvicorn_configurable
_OptionalSeconds = Annotated[int, Field(ge=-1)]


@dataclass(frozen=True)
class HeaderConfigSectionBase(ConfigSectionBase):
    """Base class of the ConfigSections that configure one security header."""

    enabled: bool = True
    """Whether or not to set this header; False leaves it out, also when the preset contains it. Default: True."""

    def as_secure_header(self) -> BaseHeader | None:
        """Return the secure header object that this section describes, or None if the header is not enabled."""
        return self._build_header() if self.enabled else None

    @abstractmethod
    def _build_header(self) -> BaseHeader:
        """Return the secure header object that this section describes; only called if enabled."""


@attributes_doc
@dataclass(frozen=True)
class HSTSConfigSection(HeaderConfigSectionBase):
    """ConfigSection for the Strict-Transport-Security header."""

    max_age: _NonNegativeInt = _ONE_YEAR_IN_SECONDS
    """Time in seconds that browsers must remember to access the site via HTTPS only; 0 makes browsers forget.
    Default: 31536000, i.e., 1 year."""

    include_subdomains: bool = True
    """Whether or not this rule applies to all subdomains as well. Default: True."""

    preload: bool = False
    """Whether or not to allow inclusion in the browsers' preload lists; requires include_subdomains = true and a
    max_age of at least 1 year. Submit the domain at https://hstspreload.org/ too. Default: False."""

    def __post_init__(self) -> None:
        if self.preload and not self.include_subdomains:
            raise ValueError("preload requires include_subdomains = true")
        if self.preload and self.max_age < _ONE_YEAR_IN_SECONDS:
            raise ValueError(f"preload requires max_age of at least {_ONE_YEAR_IN_SECONDS} (1 year)")

    def _build_header(self) -> StrictTransportSecurity:
        header = StrictTransportSecurity().max_age(self.max_age)
        if self.include_subdomains:
            header.include_subdomains()
        if self.preload:
            header.preload()
        return header


@attributes_doc
@dataclass(frozen=True)
class ReferrerPolicyConfigSection(HeaderConfigSectionBase):
    """ConfigSection for the Referrer-Policy header."""

    policy: Literal[
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    ] = "strict-origin-when-cross-origin"
    """How much referrer information is sent along with requests. Default: 'strict-origin-when-cross-origin'."""

    def _build_header(self) -> ReferrerPolicy:
        return ReferrerPolicy().custom(self.policy)


@attributes_doc
@dataclass(frozen=True)
class XFrameOptionsConfigSection(HeaderConfigSectionBase):
    """ConfigSection for the X-Frame-Options header. For a more flexible alternative, use the frame_ancestors
    directive of the Content-Security-Policy."""

    policy: Literal["DENY", "SAMEORIGIN"] = "SAMEORIGIN"
    """Whether the page may be shown in a frame never ('DENY') or only on pages of the same origin ('SAMEORIGIN').
    Default: 'SAMEORIGIN'."""

    def _build_header(self) -> XFrameOptions:
        return XFrameOptions().deny() if self.policy == "DENY" else XFrameOptions().sameorigin()


@attributes_doc
@dataclass(frozen=True)
class XContentTypeOptionsConfigSection(HeaderConfigSectionBase):
    """ConfigSection for the X-Content-Type-Options header, which prevents browsers from guessing the content type
    of a response. The only value is 'nosniff', so the only option is to enable or disable the header."""

    def _build_header(self) -> XContentTypeOptions:
        return XContentTypeOptions().nosniff()


@attributes_doc
@dataclass(frozen=True)
class CrossOriginOpenerPolicyConfigSection(HeaderConfigSectionBase):
    """ConfigSection for the Cross-Origin-Opener-Policy header."""

    policy: Literal["same-origin", "same-origin-allow-popups", "noopener-allow-popups", "unsafe-none"] = "same-origin"
    """Whether the page shares its browsing context group with cross-origin windows. Default: 'same-origin'."""

    def _build_header(self) -> CrossOriginOpenerPolicy:
        return CrossOriginOpenerPolicy().custom(self.policy)


@attributes_doc
@dataclass(frozen=True)
class CrossOriginResourcePolicyConfigSection(HeaderConfigSectionBase):
    """ConfigSection for the Cross-Origin-Resource-Policy header."""

    policy: Literal["same-origin", "same-site", "cross-origin"] = "same-origin"
    """Which origins may load the resource. Default: 'same-origin'."""

    def _build_header(self) -> CrossOriginResourcePolicy:
        header = CrossOriginResourcePolicy()
        {"same-origin": header.same_origin, "same-site": header.same_site, "cross-origin": header.cross_origin}[
            self.policy
        ]()
        return header


@attributes_doc
@dataclass(frozen=True)
class CrossOriginEmbedderPolicyConfigSection(HeaderConfigSectionBase):
    """ConfigSection for the Cross-Origin-Embedder-Policy header."""

    policy: Literal["require-corp", "credentialless", "unsafe-none"] = "require-corp"
    """Which cross-origin resources the page may embed. Default: 'require-corp'."""

    def _build_header(self) -> CrossOriginEmbedderPolicy:
        header = CrossOriginEmbedderPolicy()
        {
            "require-corp": header.require_corp,
            "credentialless": header.credentialless,
            "unsafe-none": header.unsafe_none,
        }[self.policy]()
        return header


@attributes_doc
@dataclass(frozen=True)
class CacheControlConfigSection(HeaderConfigSectionBase):  # pylint: disable=too-many-instance-attributes
    """ConfigSection for the Cache-Control header of responses. At least one directive must be set. The default
    stops all caching, which suits an API; a site with static files will want to configure this for those."""

    no_store: bool = True
    """Do not store the response in any cache. Default: True."""

    no_cache: bool = False
    """Caches must revalidate the response with the server before using it. Default: False."""

    public: bool = False
    """Shared caches may store the response, also if it is normally not cacheable. Default: False."""

    private: bool = False
    """Only the browser of the user may store the response, not shared caches. Default: False."""

    max_age: _OptionalSeconds = 0
    """Time in seconds that the response is fresh. A negative number implies not set. Default: 0."""

    s_maxage: _OptionalSeconds = -1
    """Like max_age, but for shared caches only. A negative number implies not set. Default: -1."""

    stale_while_revalidate: _OptionalSeconds = -1
    """Time in seconds that a stale response may be used while it is revalidated in the background. A negative
    number implies not set. Default: -1."""

    stale_if_error: _OptionalSeconds = -1
    """Time in seconds that a stale response may be used if revalidation fails. A negative number implies not set.
    Default: -1."""

    must_revalidate: bool = False
    """Caches must not use a stale response without revalidating it. Default: False."""

    proxy_revalidate: bool = False
    """Like must_revalidate, but for shared caches only. Default: False."""

    immutable: bool = False
    """The response will not change while it is fresh, so browsers need not revalidate it. Default: False."""

    no_transform: bool = False
    """Intermediaries must not modify the response. Default: False."""

    must_understand: bool = False
    """Caches may store the response only if they understand the status code. Default: False."""

    def __post_init__(self) -> None:
        if self.public and self.private:
            raise ValueError("public and private cannot both be set")
        if not self._has_directives():
            # secure would silently fall back to its default value: no-store, max-age=0
            raise ValueError("at least one directive must be set; use enabled = false to leave out the header")

    def _has_directives(self) -> bool:
        flags = (
            self.no_store,
            self.no_cache,
            self.public,
            self.private,
            self.must_revalidate,
            self.proxy_revalidate,
            self.immutable,
            self.no_transform,
            self.must_understand,
        )
        seconds = (self.max_age, self.s_maxage, self.stale_while_revalidate, self.stale_if_error)
        return any(flags) or any(value >= 0 for value in seconds)

    def _build_header(self) -> CacheControl:  # pylint: disable=too-many-branches
        header = CacheControl()
        if self.no_store:
            header.no_store()
        if self.no_cache:
            header.no_cache()
        if self.public:
            header.public()
        if self.private:
            header.private()
        if self.max_age >= 0:
            header.max_age(self.max_age)
        if self.s_maxage >= 0:
            header.s_maxage(self.s_maxage)
        if self.stale_while_revalidate >= 0:
            header.stale_while_revalidate(self.stale_while_revalidate)
        if self.stale_if_error >= 0:
            header.stale_if_error(self.stale_if_error)
        if self.must_revalidate:
            header.must_revalidate()
        if self.proxy_revalidate:
            header.proxy_revalidate()
        if self.immutable:
            header.immutable()
        if self.no_transform:
            header.no_transform()
        if self.must_understand:
            header.must_understand()
        return header
