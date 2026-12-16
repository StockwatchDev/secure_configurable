"""Tests that run the code in the README and load its config file and that of the docs, so that they keep working."""

import json
import re
import subprocess
import sys
import tomllib
from inspect import signature
from pathlib import Path
from typing import get_args, get_type_hints

import pytest

from secure_configurable import SecureConfigSection

ROOT = Path(__file__).parent.parent
README = ROOT / "README.md"
# not in the source distribution
USAGE_PAGE = ROOT / "docs" / "docs" / "2-Basic_usage.md"


def code_blocks(language: str, page: Path = README) -> list[str]:
    """The fenced code blocks of a Markdown page in this language; none if the page is not there."""
    text = page.read_text(encoding="utf-8") if page.is_file() else ""
    return re.findall(rf"```{language}\n(.*?)```", text, re.DOTALL)


USAGE_CONFIGS = code_blocks("toml", USAGE_PAGE)


def unknown_options(config: str) -> list[str]:
    """The options of a config file that the sections do not have, which loading it silently ignores."""
    # shortcut: needed while application_settings ignores unknown keys (0.6); re-check when 0.7 is the floor
    tables = tomllib.loads(config)
    unknown = [table for table in tables if table != "secure_config"]
    hints = get_type_hints(SecureConfigSection)
    for name, value in tables.get("secure_config", {}).items():
        if name not in signature(SecureConfigSection).parameters:
            unknown.append(name)
        # a section is typed as 'TheSection | None'; other tables, such as custom_headers, have free names
        elif section := next((arg for arg in get_args(hints[name]) if hasattr(arg, "__dataclass_fields__")), None):
            unknown += [f"{name}.{option}" for option in value if option not in signature(section).parameters]
    return unknown


# What is added to a snippet: a route, and a request to the app. No server: the ASGI app is called.
HARNESS = """

@app.get("/")
async def root() -> dict[str, str]:
    return {"message": "Hello, world!"}


async def call():
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "GET", "path": "/", "query_string": b"", "headers": [], "scheme": "http",
             "server": ("test", 80), "client": ("test", 1), "root_path": "", "http_version": "1.1"}
    await app(scope, receive, send)
    return next(message for message in sent if message["type"] == "http.response.start")


if __name__ == "__main__":
    import asyncio
    import json

    start = asyncio.run(call())
    print(json.dumps({"status": start["status"], "headers": {k.decode(): v.decode() for k, v in start["headers"]}}))
"""
MIDDLEWARE_SNIPPETS = [block for block in code_blocks("python") if "add_middleware" in block]


def test_readme_has_the_snippets() -> None:
    """Both ways of using the package are shown, so that this test does not pass by finding nothing."""
    assert len(MIDDLEWARE_SNIPPETS) == 2
    assert len(code_blocks("toml")) == 1


@pytest.mark.parametrize("snippet", MIDDLEWARE_SNIPPETS, ids=["standalone", "own_config"])
def test_snippet_sets_the_headers_of_the_config_in_the_readme(snippet: str, tmp_path: Path) -> None:
    """Each snippet is run as an application, with the config file of the README: the headers must be in the response."""
    pytest.importorskip("fastapi")
    (tmp_path / "config.toml").write_text(code_blocks("toml")[0], encoding="utf-8")
    (tmp_path / "app.py").write_text(snippet + HARNESS, encoding="utf-8")
    command = [sys.executable, "app.py", "-c", "config.toml"]
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=120, cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    response = json.loads(result.stdout)
    headers = {name.lower(): value for name, value in response["headers"].items()}
    assert response["status"] == 200
    assert headers["strict-transport-security"] == "max-age=63072000; includeSubDomains"  # from the section
    assert "img-src 'self' data:" in headers["content-security-policy"]  # from the section
    assert "style-src" not in headers["content-security-policy"]  # left out by the section
    assert headers["referrer-policy"] == "strict-origin-when-cross-origin"  # from the preset
    assert "permissions-policy" not in headers  # removed by the section


@pytest.mark.skipif(not USAGE_PAGE.is_file(), reason="the docs are not in this tree")
def test_usage_page_has_the_config() -> None:
    """So that the test below does not pass by finding nothing."""
    assert len(USAGE_CONFIGS) == 1


@pytest.mark.parametrize("config", code_blocks("toml") + USAGE_CONFIGS)
def test_every_config_is_valid(config: str, tmp_path: Path) -> None:
    """Each config file of the README and the usage page has existing options only and can be shown."""
    assert not unknown_options(config)
    (tmp_path / "config.toml").write_text(config, encoding="utf-8")
    command = [sys.executable, "-m", "secure_configurable", "-c", "config.toml"]
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=60, cwd=tmp_path)
    assert result.returncode == 0, result.stderr


def test_unknown_options_are_found() -> None:
    """The check above finds misspelled names at each level, and leaves free names alone."""
    config = """
[secure_confg]
[secure_config]
presett = "basic"
custom_headers = { "X-Free-Name" = "1" }
[secure_config.hsts]
max_agee = 1
"""
    assert unknown_options(config) == ["secure_confg", "presett", "hsts.max_agee"]
