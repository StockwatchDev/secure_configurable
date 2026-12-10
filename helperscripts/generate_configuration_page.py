"""Generate the tables of options in docs/docs/3-Configuration.md from the config classes.

The text outside the markers in that file is written by hand; the part between the markers is generated from the
fields, types, defaults and docstrings of the classes, so that it cannot differ from the code. After changing an
option, run 'python helperscripts/generate_configuration_page.py'; the test in tests/test_docs.py fails if you forget.
"""

import dataclasses
import inspect
import json
import re
import sys
import textwrap
import types
import typing
from pathlib import Path
from typing import Any

from attributes_doc import get_doc
from secure import Preset, Secure

from secure_configurable import SecureConfigSection
from secure_configurable.header_section_base import HeaderConfigSectionBase

PAGE = Path(__file__).parent.parent / "docs" / "docs" / "3-Configuration.md"
BEGIN = "<!-- BEGIN GENERATED OPTIONS (helperscripts/generate_configuration_page.py) -->"
END = "<!-- END GENERATED OPTIONS -->"
TABLE_NAME = "secure_config"  # the name of the field of SecureConfigSection in the config class of the examples


def _text(doc: str) -> str:
    """Docstring text for a table cell or paragraph: single line, safe for Markdown tables and no HTML."""
    text = " ".join(doc.split())
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _description(cls: type, name: str) -> str:
    """The docstring of a field, without its final sentence 'Default: ...', which the Default column has."""
    doc = get_doc(cls, name)
    assert doc, f"{cls.__name__}.{name} has no docstring"
    return _text(re.sub(r"\s*Default: .*$", "", " ".join(doc.split())))


def _type_text(annotation: Any) -> str:
    """The type of a field in the terms of a config file."""
    origin = typing.get_origin(annotation)
    args = typing.get_args(annotation)
    if origin is typing.Literal:
        return " \\| ".join(json.dumps(arg) for arg in args)
    if origin is tuple:
        return f"list[{_type_text(args[0])}]"
    if origin is dict:
        return f"table of {_type_text(args[0])} = {_type_text(args[1])}"
    return str(annotation.__name__)


def _value_text(value: Any) -> str:
    """A value as it is written in a TOML file."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return json.dumps(value)
    if isinstance(value, (tuple, list)):
        return "[" + ", ".join(_value_text(item) for item in value) + "]"
    if isinstance(value, dict):
        return (
            "{ " + ", ".join(f"{key} = {_value_text(item)}" for key, item in value.items()) + " }" if value else "{}"
        )
    raise TypeError(f"no text for {value!r}")


def _default(field: dataclasses.Field[Any]) -> Any:
    if field.default is not dataclasses.MISSING:
        return field.default
    if field.default_factory is not dataclasses.MISSING:
        return field.default_factory()
    raise ValueError(f"{field.name} has no default")


def _table(cls: type, fields: list[dataclasses.Field[Any]]) -> list[str]:
    hints = typing.get_type_hints(cls)
    lines = ["| **Option** | **Type** | **Default** | **Description** |", "| --- | --- | --- | --- |"]
    for field in fields:
        default = f"`{_value_text(_default(field))}`".replace("|", "\\|")
        lines.append(
            f"| {field.name} | {_type_text(hints[field.name])} | {default} | {_description(cls, field.name)} |"
        )
    return lines


def _section_class(annotation: Any) -> type[HeaderConfigSectionBase] | None:
    """The class of a field that is an optional header section, otherwise None."""
    # 'X | None' has the origin typing.Union as of Python 3.14, and types.UnionType before that
    union_types = (typing.Union, types.UnionType)  # pylint: disable=consider-alternative-union-syntax
    if typing.get_origin(annotation) in union_types:
        for arg in typing.get_args(annotation):
            if isinstance(arg, type) and issubclass(arg, HeaderConfigSectionBase):
                return arg
    return None


def _presets_lines() -> list[str]:
    """The headers that each preset of secure sets: a table for the short values, code blocks for the long CSP."""
    headers = {
        preset: {h.header_name: h.header_value for h in Secure.from_preset(preset).headers_list} for preset in Preset
    }
    csp = "Content-Security-Policy"
    names = sorted({name for values in headers.values() for name in values} - {csp})

    def cell(values: dict[str, str], name: str) -> str:
        if name not in values:
            return "-"
        return f"`{values[name]}`".replace("|", "\\|") if values[name] else "*empty*"

    lines = [
        "## Contents of the presets ##",
        "",
        "The headers that each preset of `secure` sets; `-` means that the preset does not set the",
        "header. A section for a header **replaces** the header of the preset as a whole: what you do not set in the",
        "section gets the default of the section, as listed below, and not the value of the preset. Compare with this",
        "page, and check the result for your file with `python -m secure_configurable -c config.toml`.",
        "",
        "| **Header** | " + " | ".join(f"**{preset.value}**" for preset in Preset) + " |",
        "| --- |" + " --- |" * len(headers),
    ]
    lines += [f"| {name} | " + " | ".join(cell(values, name) for values in headers.values()) + " |" for name in names]
    lines += ["", f"The {csp} of the presets, with one directive per line:", ""]
    for preset, values in headers.items():
        lines += [f"**{preset.value}**", "", "```text", values.get(csp, "(not set)").replace("; ", ";\n"), "```", ""]
    return lines


def render() -> str:
    """The generated part of the page."""
    hints = typing.get_type_hints(SecureConfigSection)
    all_fields = dataclasses.fields(SecureConfigSection)
    own_fields = [field for field in all_fields if _section_class(hints[field.name]) is None]
    lines = _presets_lines()
    lines += ["## Secure ##", "", f"TOML table: `[{TABLE_NAME}]`", ""]
    lines += _table(SecureConfigSection, own_fields) + [""]
    for field in all_fields:
        if (section := _section_class(hints[field.name])) is None:
            continue
        header = re.match(r"ConfigSection for the (\S+) header", section.__doc__ or "")
        assert header, f"the docstring of {section.__name__} must start with 'ConfigSection for the <name> header'"
        lines += [f"## {header.group(1)} ##", "", f"TOML table: `[{TABLE_NAME}.{field.name}]`", ""]
        paragraphs = inspect.cleandoc(section.__doc__ or "").split("\n\n")
        # a paragraph that only says what the heading says is left out
        redundant = f"{header.group(0)}."
        lines += [
            textwrap.fill(_text(paragraph), 119, break_long_words=False, break_on_hyphens=False) + "\n"
            for paragraph in paragraphs
            if " ".join(paragraph.split()) != redundant
        ]
        lines += _table(section, list(dataclasses.fields(section))) + [""]
    return "\n".join(lines).rstrip() + "\n"


def update(page_text: str) -> str:
    """The text of the page with the generated part replaced by a new one."""
    before, rest = page_text.split(BEGIN, 1)
    _, after = rest.split(END, 1)
    return f"{before}{BEGIN}\n\n{render()}\n{END}{after}"


if __name__ == "__main__":
    current = PAGE.read_text(encoding="utf-8")
    new = update(current)
    if "--check" in sys.argv:
        sys.exit(
            0 if new == current else f"{PAGE} is out of date; run python helperscripts/generate_configuration_page.py"
        )
    PAGE.write_text(new, encoding="utf-8", newline="\n")
