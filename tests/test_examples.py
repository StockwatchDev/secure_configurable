"""Tests that run the examples, so that they keep working."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).parent.parent / "examples"


def run_example(name: str) -> subprocess.CompletedProcess[str]:
    """Run an example the way that its documentation says, in a new process because they all have a 'config' module."""
    command = [sys.executable, str(EXAMPLES / name), "-c", str(EXAMPLES / name / "config.toml")]
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=120)
    assert result.returncode == 0, result.stderr
    return result


def test_standalone() -> None:
    """The first example shows replaced and removed headers, and those that stay as in the preset."""
    lines = run_example("1_standalone").stdout.splitlines()
    assert "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload" in lines
    assert "Referrer-Policy: no-referrer" in lines
    assert "X-Frame-Options: SAMEORIGIN" in lines  # from the preset
    assert not [line for line in lines if line.startswith("Permissions-Policy")]


def test_in_your_own_config() -> None:
    """The second example sets headers from several sections and checks the group of the reports."""
    lines = run_example("2_in_your_own_config").stdout.splitlines()
    assert lines[0] == "Headers for example:"
    assert 'Reporting-Endpoints: csp-group="https://example.com/csp-reports"' in lines
    assert "Cache-Control: public, max-age=300" in lines
    assert 'Cross-Origin-Opener-Policy-Report-Only: same-origin; report-to="csp-group"' in lines
    csp = next(line for line in lines if line.startswith("Content-Security-Policy: "))
    assert csp.endswith("img-src 'self' data:; report-to csp-group")
    assert "style-src" not in csp


def test_fastapi() -> None:
    """The third example sets the headers on a response of the application; no server, the ASGI app is called."""
    pytest.importorskip("fastapi")
    script = f"""
import asyncio, json, sys
sys.path.insert(0, {str(EXAMPLES / "3_fastapi")!r})
sys.argv = ["x", "-c", {str(EXAMPLES / "3_fastapi" / "config.toml")!r}]
import config, main

async def call():
    sent = []
    async def receive():
        return {{"type": "http.request", "body": b"", "more_body": False}}
    async def send(message):
        sent.append(message)
    scope = {{"type": "http", "method": "GET", "path": "/", "query_string": b"", "headers": [], "scheme": "http",
              "server": ("test", 80), "client": ("test", 1), "root_path": "", "http_version": "1.1"}}
    await main.app(scope, receive, send)
    return sent[0]

start = asyncio.run(call())
print(json.dumps({{"status": start["status"], "headers": {{k.decode(): v.decode() for k, v in start["headers"]}}}}))
"""
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False, timeout=120)
    assert result.returncode == 0, result.stderr
    response = json.loads(result.stdout)
    headers = response["headers"]
    assert response["status"] == 200
    assert headers["Cache-Control"] == "no-store, max-age=0"
    assert headers["X-Frame-Options"] == "DENY"  # from the strict preset
    directives = {part.split()[0]: part.split()[1:] for part in headers["Content-Security-Policy"].split("; ")}
    sources = ["'self'", "https://cdn.jsdelivr.net", "'unsafe-inline'"]  # as in the config file of the example
    assert directives["script-src"] == sources
    assert directives["style-src"] == sources
    assert "Cross-Origin-Embedder-Policy" not in headers
