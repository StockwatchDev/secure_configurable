"""Tests that run the code in the README, so that it keeps working."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

README = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")


def code_blocks(language: str) -> list[str]:
    """The fenced code blocks of the README in this language."""
    return re.findall(rf"```{language}\n(.*?)```", README, re.DOTALL)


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
