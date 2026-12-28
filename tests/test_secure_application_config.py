"""Tests for using secure-configurable with only a config file."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from secure import Secure

from secure_configurable import print_headers_from_cli, secure_from_cli

CONFIG = """
[secure_config]
preset = "basic"

[secure_config.hsts]
max_age = {max_age}
"""


def write_config(folder: Path, text: str) -> str:
    """Write a config file and return its path"""
    path = folder / "config.toml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_secure_from_config_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The headers follow the file, also when called a second time with another file."""
    for max_age in (600, 700):
        monkeypatch.setattr(sys, "argv", ["x", "-c", write_config(tmp_path, CONFIG.format(max_age=max_age))])
        headers = secure_from_cli().headers
        assert headers["Strict-Transport-Security"] == f"max-age={max_age}; includeSubDomains"
        assert headers["Referrer-Policy"] == "no-referrer"  # from the preset


def test_without_config_file_gives_the_default_preset(tmp_path: Path) -> None:
    """Without -c, you get what secure recommends. A new process, because a loaded config stays loaded."""
    # an empty home, so that a default config file of whoever runs the test is not found
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    command = [sys.executable, "-m", "secure_configurable"]
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=60, env=env)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str(Secure.with_default_headers())


def test_print_headers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The headers are printed as 'Name: value' lines."""
    monkeypatch.setattr(sys, "argv", ["x", "-c", write_config(tmp_path, CONFIG.format(max_age=600))])
    print_headers_from_cli()
    printed = capsys.readouterr().out.splitlines()
    assert "Strict-Transport-Security: max-age=600; includeSubDomains" in printed
    assert "X-Frame-Options: SAMEORIGIN" in printed


def test_invalid_config_gives_a_message(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """An invalid config gives a message that names the parameter, and no traceback."""
    text = "[secure_config.hsts]\npreload = true\ninclude_subdomains = false\n"
    monkeypatch.setattr(sys, "argv", ["x", "-c", write_config(tmp_path, text)])
    with pytest.raises(SystemExit, match=r"(?s)invalid configuration.*preload requires include_subdomains"):
        print_headers_from_cli()


def test_config_file_that_is_asked_for_must_exist(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A mistyped path would otherwise give the default headers, which looks like a valid result."""
    monkeypatch.setattr(sys, "argv", ["x", "-c", str(tmp_path / "typo.toml")])
    with pytest.raises(FileNotFoundError, match="typo.toml"):
        secure_from_cli()
    with pytest.raises(SystemExit, match="config file not found"):
        print_headers_from_cli()


@pytest.mark.parametrize("name", ["config.ini", "config.yaml", "config"])
def test_config_file_must_be_toml_or_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str) -> None:
    """Another kind of file is not read, which would give the default headers without an error."""
    path = tmp_path / name
    path.write_text(CONFIG.format(max_age=600), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["x", "-c", str(path)])
    with pytest.raises(ValueError, match="must be a .toml or .json file"):
        secure_from_cli()
    with pytest.raises(SystemExit, match="must be a .toml or .json file"):
        print_headers_from_cli()


def test_shortened_option_of_the_application_is_left_alone(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """--config of an application must not be read as a shortened --config_filepath."""
    path = write_config(tmp_path, CONFIG.format(max_age=600))
    monkeypatch.setattr(sys, "argv", ["x", "-c", path, "--config", str(tmp_path / "app.yaml")])
    assert secure_from_cli().headers["Strict-Transport-Security"] == "max-age=600; includeSubDomains"


@pytest.mark.parametrize(
    ("text", "unknown"),
    [
        ("[secure_config]\npresett = 'basic'\n", "secure_config.presett"),
        ("[secure_config.hsts]\nmax_agee = 1\n", "secure_config.hsts.max_agee"),
        ("[secure_confg]\npreset = 'basic'\n", "secure_confg"),
    ],
)
def test_print_headers_refuses_misspelled_names(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str, unknown: str
) -> None:
    """The command is used to check a file, so it must not succeed if a setting is not read."""
    monkeypatch.setattr(sys, "argv", ["x", "-c", write_config(tmp_path, text)])
    with pytest.raises(SystemExit, match=rf"invalid configuration: unknown parameter\(s\): {unknown}$"):
        print_headers_from_cli()
    secure_from_cli()  # an application only gets the warning


def test_print_headers_allows_tables_of_the_application(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The config file of an application has more than the table of this package."""
    text = "[my_app]\nname = 'x'\n[server_config]\nport = 1\n" + CONFIG.format(max_age=600)
    monkeypatch.setattr(sys, "argv", ["x", "-c", write_config(tmp_path, text)])
    print_headers_from_cli()


def test_help_is_left_to_the_application(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """--help is for the parser of the application that calls secure_from_cli()."""
    monkeypatch.setattr(sys, "argv", ["x", "--help", "-c", write_config(tmp_path, CONFIG.format(max_age=600))])
    assert secure_from_cli().headers["Strict-Transport-Security"] == "max-age=600; includeSubDomains"


def test_python_m_help() -> None:
    """The command of this package does have its own help."""
    command = [sys.executable, "-m", "secure_configurable", "--help"]
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=60)
    assert result.returncode == 0, result.stderr
    assert "Show the security headers of a config file" in result.stdout


def test_python_m(tmp_path: Path) -> None:
    """'python -m secure_configurable -c <file>' prints the headers."""
    command = [sys.executable, "-m", "secure_configurable", "-c", write_config(tmp_path, CONFIG.format(max_age=600))]
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=60)
    assert result.returncode == 0, result.stderr
    assert "Strict-Transport-Security: max-age=600; includeSubDomains" in result.stdout.splitlines()


def test_python_m_shows_warnings_of_application_settings(tmp_path: Path) -> None:
    """The command sets up logging, so that what application_settings reports is not lost."""
    path = tmp_path / "c.ini"
    path.write_text("", encoding="utf-8")
    command = [sys.executable, "-m", "secure_configurable", "-c", str(path)]
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=60)
    assert "Unknown file format" in result.stderr


def test_python_m_with_invalid_config(tmp_path: Path) -> None:
    """The exit code says that it failed, and the message is the only thing on stderr."""
    text = "[secure_config.hsts]\nmax_age = -1\n"
    command = [sys.executable, "-m", "secure_configurable", "-c", write_config(tmp_path, text)]
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=60)
    assert result.returncode == 1
    assert "invalid configuration" in result.stderr
    assert "Traceback" not in result.stderr
