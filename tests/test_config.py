"""Tests for the SecureConfigSection: how the headers of a preset are replaced, removed and added to."""

from importlib.metadata import version as get_installed_version
from pathlib import Path

import application_settings
import pytest
from application_settings import ConfigBase, dataclass
from packaging.version import parse
from pydantic import ValidationError
from secure import Preset, Secure

from secure_configurable.config import SecureConfigSection
from secure_configurable.csp import CSPConfigSection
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


def lines(secure: Secure) -> list[str]:
    """The headers that secure sets, as 'Name: value' lines in the order that they are set."""
    return str(secure).splitlines()


def names(secure: Secure) -> list[str]:
    """The names of the headers that secure sets."""
    return [line.split(":", 1)[0] for line in lines(secure)]


@pytest.mark.parametrize("preset", list(Preset))
def test_preset_without_sections_is_the_preset_of_secure(preset: Preset) -> None:
    """If nothing is configured, then you get what secure gives you for the preset."""
    assert lines(SecureConfigSection(preset=preset.value).as_secure()) == lines(Secure.from_preset(preset))


def test_default_preset_is_the_default_of_secure() -> None:
    """The default preset is the one that secure recommends."""
    assert lines(SecureConfigSection().as_secure()) == lines(Secure.with_default_headers())


def test_unknown_preset_is_refused() -> None:
    """A preset that does not exist fails when loading."""
    with pytest.raises(ValidationError):
        SecureConfigSection(preset="paranoid")  # type: ignore[arg-type]


def test_section_replaces_header_of_preset_in_place() -> None:
    """A section replaces the header, keeps its position, and leaves the other headers alone."""
    before = lines(Secure.with_default_headers())
    after = lines(SecureConfigSection(hsts=HSTSConfigSection(max_age=600)).as_secure())
    index = names(Secure.with_default_headers()).index("Strict-Transport-Security")
    assert after[index] == "Strict-Transport-Security: max-age=600; includeSubDomains"
    assert after[:index] + after[index + 1 :] == before[:index] + before[index + 1 :]


def test_section_replaces_as_a_whole_with_its_own_defaults() -> None:
    """The section is not merged with the header of the preset: its defaults apply, not those of the preset."""
    secure = SecureConfigSection(preset="basic", csp=CSPConfigSection()).as_secure()
    assert (
        "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; "
        in str(secure)
    )
    assert "font-src" not in str(secure)


def test_disabled_section_removes_header() -> None:
    """With 'enabled = false', the header of the preset is gone."""
    secure = SecureConfigSection(
        csp=CSPConfigSection(enabled=False), hsts=HSTSConfigSection(enabled=False)
    ).as_secure()
    assert "Content-Security-Policy" not in names(secure)
    assert "Strict-Transport-Security" not in names(secure)
    assert len(lines(secure)) == len(lines(Secure.with_default_headers())) - 2


def test_section_for_header_that_the_preset_lacks_adds_it() -> None:
    """The balanced preset has no Cache-Control, so that is added at the end."""
    secure = SecureConfigSection(cache_control=CacheControlConfigSection()).as_secure()
    assert names(secure)[-1] == "Cache-Control"
    assert len(lines(secure)) == len(lines(Secure.with_default_headers())) + 1


def test_disabled_section_for_header_that_the_preset_lacks_changes_nothing() -> None:
    """There is nothing to remove."""
    secure = SecureConfigSection(cache_control=CacheControlConfigSection(enabled=False)).as_secure()
    assert lines(secure) == lines(Secure.with_default_headers())


def test_every_section_replaces_its_header_in_the_strict_preset() -> None:
    """Each section is matched to the header that it replaces, which needs the right kind of header in the preset."""
    secure = SecureConfigSection(
        preset="strict",
        csp=CSPConfigSection(default_src=("https://a.example.com",)),
        hsts=HSTSConfigSection(max_age=1),
        permissions_policy=PermissionsPolicyConfigSection(features={"camera": ("self",)}),
        referrer_policy=ReferrerPolicyConfigSection(policy="origin"),
        x_frame_options=XFrameOptionsConfigSection(policy="SAMEORIGIN"),
        x_content_type_options=XContentTypeOptionsConfigSection(),
        cross_origin_opener_policy=CrossOriginOpenerPolicyConfigSection(policy="unsafe-none"),
        cross_origin_resource_policy=CrossOriginResourcePolicyConfigSection(policy="cross-origin"),
        cross_origin_embedder_policy=CrossOriginEmbedderPolicyConfigSection(policy="unsafe-none"),
        cache_control=CacheControlConfigSection(max_age=5, no_store=False),
    ).as_secure()
    strict = Secure.from_preset(Preset.STRICT)
    # all replaced in place, but the strict preset has no Cross-Origin-Resource-Policy, so that one is added at the end
    assert names(secure) == [*names(strict), "Cross-Origin-Resource-Policy"]
    result = {line.split(": ", 1)[0]: line.split(": ", 1)[1] for line in lines(secure)}
    assert result["Content-Security-Policy"].startswith("default-src https://a.example.com;")
    assert result["Strict-Transport-Security"] == "max-age=1; includeSubDomains"
    assert result["Permissions-Policy"] == "camera=(self)"
    assert result["Referrer-Policy"] == "origin"
    assert result["X-Frame-Options"] == "SAMEORIGIN"
    assert result["Cross-Origin-Opener-Policy"] == "unsafe-none"
    assert (
        result["Cross-Origin-Resource-Policy"] == "cross-origin" if "Cross-Origin-Resource-Policy" in result else True
    )
    assert result["Cross-Origin-Embedder-Policy"] == "unsafe-none"
    assert result["Cache-Control"] == "max-age=5"


def test_csp_report_only_replaces_the_enforcing_policy() -> None:
    """The report-only policy has another header name, but still replaces the CSP of the preset."""
    secure = SecureConfigSection(csp=CSPConfigSection(report_only=True)).as_secure()
    assert "Content-Security-Policy-Report-Only" in names(secure)
    assert "Content-Security-Policy" not in names(secure)


def test_reporting_endpoints_are_added_and_resolved() -> None:
    """The header is set when secure applies its headers, also though secure does not know it."""
    secure = SecureConfigSection(
        csp=CSPConfigSection(report_to="csp-group"),
        reporting_endpoints=ReportingEndpointsConfigSection(endpoints={"csp-group": "https://example.com/r"}),
    ).as_secure()
    assert secure.headers["Reporting-Endpoints"] == 'csp-group="https://example.com/r"'
    assert secure.headers["Content-Security-Policy"].endswith("report-to csp-group")


def test_reporting_endpoints_can_be_replaced_by_name_only() -> None:
    """The header is a custom header, so it is recognized by its name."""
    secure = SecureConfigSection(
        custom_headers={"X-Other": "1"},
        reporting_endpoints=ReportingEndpointsConfigSection(endpoints={"a": "https://example.com/r"}),
    ).as_secure()
    assert names(secure)[-2:] == ["X-Other", "Reporting-Endpoints"]


@pytest.mark.parametrize(
    "reporting_endpoints",
    [
        None,
        ReportingEndpointsConfigSection(endpoints={"other": "https://example.com/r"}),
        ReportingEndpointsConfigSection(enabled=False),
    ],
)
def test_csp_report_to_needs_its_endpoint(reporting_endpoints: ReportingEndpointsConfigSection | None) -> None:
    """Reports that are sent to a group that is not defined go nowhere, which is a mistake in the config."""
    with pytest.raises(ValueError, match="csp-group"):
        SecureConfigSection(csp=CSPConfigSection(report_to="csp-group"), reporting_endpoints=reporting_endpoints)


def test_disabled_csp_needs_no_endpoint() -> None:
    """If the CSP is not set, then it does not report."""
    SecureConfigSection(csp=CSPConfigSection(report_to="csp-group", enabled=False))


def test_custom_headers_are_added() -> None:
    """Custom headers come after those of the preset."""
    secure = SecureConfigSection(custom_headers={"X-One": "1", "X-Two": "two words"}).as_secure()
    assert lines(secure)[-2:] == ["X-One: 1", "X-Two: two words"]


def test_custom_header_replaces_header_of_preset_by_name() -> None:
    """A custom header replaces that of the preset with the same name, ignoring case, in place."""
    secure = SecureConfigSection(preset="basic", custom_headers={"origin-agent-cluster": "?0"}).as_secure()
    basic = lines(Secure.from_preset(Preset.BASIC))
    expected = [("origin-agent-cluster: ?0" if line.startswith("Origin-Agent-Cluster") else line) for line in basic]
    assert lines(secure) == expected


def test_custom_header_and_section_for_the_same_header_are_refused() -> None:
    """It is unclear which one is meant."""
    with pytest.raises(ValueError, match="Cache-Control is set in custom_headers and has a section"):
        SecureConfigSection(custom_headers={"cache-control": "no-cache"}, cache_control=CacheControlConfigSection())


def test_custom_header_and_reporting_endpoints_section_are_refused() -> None:
    """This section finds its header by name, so it used to replace the custom header without a message."""
    endpoints = {"a": "https://a.example/r"}
    for enabled in (True, False):
        section = ReportingEndpointsConfigSection(enabled=enabled, endpoints=endpoints if enabled else {})
        with pytest.raises(ValueError, match="Reporting-Endpoints is set in custom_headers and has a section"):
            SecureConfigSection(reporting_endpoints=section, custom_headers={"reporting-endpoints": 'x="/r"'})


def test_duplicate_custom_headers_that_differ_in_case_are_refused() -> None:
    """Header names are not case sensitive."""
    with pytest.raises(ValueError, match="more than once"):
        SecureConfigSection(custom_headers={"X-One": "1", "x-one": "2"})


@pytest.mark.parametrize(
    "custom_headers",
    [
        {"X Bad": "1"},
        {"": "1"},
        {"X:Bad": "1"},
        {"X-Bad": "1\r\nSet-Cookie: a=b"},  # older versions of secure accept this
        {"X-Bad": "1\nSet-Cookie: a=b"},
        {"X-Bad": "1\x00"},
        {"X-Bad": "1\x7f"},
        {"X-Bad": "\u65e5\u672c"},  # an ASGI server sends latin-1, so this would fail on every response
    ],
)
def test_invalid_custom_headers_are_refused(custom_headers: dict[str, str]) -> None:
    """Names that are no header names, and values that would end the header, are refused whatever secure does."""
    with pytest.raises(ValidationError):
        SecureConfigSection(custom_headers=custom_headers)


def test_custom_header_value_may_contain_a_tab() -> None:
    """Only the other control characters are refused."""
    assert lines(SecureConfigSection(custom_headers={"X-Tab": "a\tb"}).as_secure())[-1] == "X-Tab: a\tb"


def test_as_secure_gives_a_new_object_each_time() -> None:
    """Changing the headers of one Secure must not change the config or other Secures."""
    section = SecureConfigSection()
    first, second = section.as_secure(), section.as_secure()
    assert first is not second
    first.headers_list.clear()
    assert lines(section.as_secure()) == lines(Secure.with_default_headers())


@pytest.mark.skipif(
    parse(get_installed_version("application_settings")).release < (0, 7),
    reason="application_settings before 0.7 silently ignores unknown parameters. TODO: require >=0.7, drop this skip",
)
def test_typo_in_file_is_refused_in_strict_mode(tmp_path: Path) -> None:
    """A misspelled parameter would leave a header weaker than intended, so strict mode must refuse the file."""
    # does not exist before 0.7, so it cannot be imported by name at the top; TODO: do that when 0.7 is required
    unknown_parameter_error = getattr(application_settings, "UnknownParameterError")

    config_file = tmp_path / "config.toml"
    config_file.write_text(
        "[application_config]\nstrict_mode = true\n\n[secure.hsts]\nmax_agee = 600\n", encoding="utf-8"
    )

    @dataclass(frozen=True)
    class ExampleConfig(ConfigBase):
        """Config for this test"""

        secure: SecureConfigSection = SecureConfigSection()

    with pytest.raises(unknown_parameter_error, match=r"secure\.hsts\.max_agee"):
        ExampleConfig.set_filepath(config_file, load=True)


def test_load_from_file(tmp_path: Path) -> None:
    """The way that the config file is meant to be written."""
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[secure]
preset = "strict"

[secure.hsts]
max_age = 600
include_subdomains = false

[secure.csp]
img_src = ["'self'", "data:"]
style_src = []
report_to = "csp-group"

[secure.permissions_policy.features]
camera = ["self"]
geolocation = []

[secure.cache_control]
enabled = false

[secure.reporting_endpoints.endpoints]
csp-group = "https://example.com/csp-reports"

[secure.custom_headers]
X-Custom = "yes"

""",
        encoding="utf-8",
    )

    @dataclass(frozen=True)
    class ExampleConfig(ConfigBase):
        """Config for this test"""

        secure: SecureConfigSection = SecureConfigSection()

    ExampleConfig.set_filepath(config_file, load=True)
    headers = ExampleConfig.get().secure.as_secure().headers

    assert headers["Strict-Transport-Security"] == "max-age=600"
    assert headers["Content-Security-Policy"] == (
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; "
        "form-action 'self'; img-src 'self' data:; report-to csp-group"
    )
    assert headers["Permissions-Policy"] == "camera=(self), geolocation=()"
    assert "Cache-Control" not in headers
    assert headers["Reporting-Endpoints"] == 'csp-group="https://example.com/csp-reports"'
    assert headers["X-Custom"] == "yes"
    assert headers["Referrer-Policy"] == "no-referrer"  # from the preset
    assert headers["Cross-Origin-Embedder-Policy"] == "require-corp"  # from the preset
