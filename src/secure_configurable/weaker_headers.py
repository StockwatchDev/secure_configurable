"""Find out how a header that replaces a header of a preset is weaker than that one.

A section replaces the header of the preset as a whole, so what is not set in the section gets the default of the
section and not the value of the preset, which can silently give a weaker header. The comparison is made on the values
as they are sent, so it does not depend on how the header was built. Headers without a rule here are not compared.
"""

from __future__ import annotations

import re
from collections.abc import Callable

_Check = Callable[[str, str], list[str]]


def _ranked(order: tuple[str, ...]) -> _Check:
    """A check for a header with one value from a list of known values, strongest first."""

    def check(old: str, new: str) -> list[str]:
        old_value, new_value = old.strip().lower(), new.strip().lower()
        if old_value in order and new_value in order and order.index(new_value) > order.index(old_value):
            return [f"'{new}' instead of '{old}'"]
        return []

    return check


def _hsts(old: str, new: str) -> list[str]:
    def parse(value: str) -> tuple[int, bool, bool]:
        max_age = re.search(r"max-age=(\d+)", value, re.IGNORECASE)
        directives = {directive.strip().lower() for directive in value.split(";")}
        return int(max_age.group(1)) if max_age else 0, "includesubdomains" in directives, "preload" in directives

    (old_age, old_subdomains, old_preload), (new_age, new_subdomains, new_preload) = parse(old), parse(new)
    reasons = [f"max-age is {new_age} instead of {old_age}"] if new_age < old_age else []
    if old_subdomains and not new_subdomains:
        reasons.append("includeSubDomains is missing")
    if old_preload and not new_preload:
        reasons.append("preload is missing")
    return reasons


def _features(value: str) -> dict[str, frozenset[str]]:
    """The allowlist per feature of a Permissions-Policy, e.g. 'camera=(), geolocation=(self)'."""
    return {
        feature: frozenset(allowlist.strip("()").split())
        for feature, allowlist in re.findall(r"([a-z0-9-]+)=(\([^)]*\)|\*)", value.lower())
    }


def _permissions_policy(old: str, new: str) -> list[str]:
    new_features = _features(new)
    reasons = []
    for feature, allowed in _features(old).items():
        if (new_allowed := new_features.get(feature)) is None:
            reasons.append(f"{feature} is no longer restricted")
        elif extra := new_allowed - allowed:
            reasons.append(f"{feature} is also allowed for {', '.join(sorted(extra))}")
    return reasons


# The directive that a fetch directive falls back on if it is not set; the other directives do not fall back.
_FALLBACKS: dict[str, tuple[str, ...]] = {
    "script-src": ("default-src",),
    "script-src-elem": ("script-src", "default-src"),
    "script-src-attr": ("script-src", "default-src"),
    "style-src": ("default-src",),
    "style-src-elem": ("style-src", "default-src"),
    "style-src-attr": ("style-src", "default-src"),
    "child-src": ("default-src",),
    "frame-src": ("child-src", "default-src"),
    "worker-src": ("child-src", "script-src", "default-src"),
    "connect-src": ("default-src",),
    "font-src": ("default-src",),
    "img-src": ("default-src",),
    "manifest-src": ("default-src",),
    "media-src": ("default-src",),
    "object-src": ("default-src",),
}
_NOT_RESTRICTIONS = frozenset({"report-uri", "report-to"})


def _policy(value: str) -> dict[str, frozenset[str]]:
    """The sources per directive of a policy; 'none' is the same as no sources at all."""
    policy: dict[str, frozenset[str]] = {}
    for part in value.split(";"):
        if tokens := part.split():
            # a browser uses the first of a directive that is given twice
            policy.setdefault(tokens[0].lower(), frozenset(token.lower() for token in tokens[1:]) - {"'none'"})
    return policy


def _effective(policy: dict[str, frozenset[str]], directive: str) -> frozenset[str] | None:
    """The sources that apply to a directive, or None if it is not restricted by this policy."""
    for name in (directive, *_FALLBACKS.get(directive, ())):
        if name in policy:
            return policy[name]
    return None


def _csp(old: str, new: str) -> list[str]:
    old_policy, new_policy = _policy(old), _policy(new)
    reasons = []
    for directive in sorted((old_policy.keys() | new_policy.keys()) - _NOT_RESTRICTIONS):
        if (before := _effective(old_policy, directive)) is None:
            continue
        if (after := _effective(new_policy, directive)) is None:
            reasons.append(f"{directive} is no longer set")
        elif extra := after - before:
            reasons.append(f"{directive} also allows {', '.join(sorted(extra))}")
    return reasons


_CHECKS: dict[str, _Check] = {
    "content-security-policy": _csp,
    "cross-origin-embedder-policy": _ranked(("require-corp", "credentialless", "unsafe-none")),
    "cross-origin-opener-policy": _ranked(
        ("same-origin", "noopener-allow-popups", "same-origin-allow-popups", "unsafe-none")
    ),
    "cross-origin-resource-policy": _ranked(("same-origin", "same-site", "cross-origin")),
    "permissions-policy": _permissions_policy,
    "referrer-policy": _ranked(
        (
            "no-referrer",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "origin",
            "origin-when-cross-origin",
            "no-referrer-when-downgrade",
            "unsafe-url",
        )
    ),
    "strict-transport-security": _hsts,
    "x-frame-options": _ranked(("deny", "sameorigin")),
}


def weaker_in(name: str, old: str, new: str) -> list[str]:
    """How the value 'new' of the header with this name is weaker than the value 'old'; empty if it is not weaker,
    or if there is no rule for the header."""
    check = _CHECKS.get(name.lower())
    return check(old, new) if check else []
