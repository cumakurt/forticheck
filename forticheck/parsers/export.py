"""Read FortiOS's indentation-based export dialect without evaluating YAML tags."""

from __future__ import annotations

import re
import shlex

import yaml

_SECTION = re.compile(r"[a-z][a-z0-9_-]*:")
_FIELD = re.compile(r"([a-zA-Z0-9_-]+):(?:\s+(.*))?")
_MULTI = re.compile(r"""^\s*(?:set|append)\s+[\w-]+\s+(['"])""")


def is_yaml_export(text: str) -> bool:
    for line in text.splitlines():
        line = line.strip()
        if line and line != "---" and not line.startswith("#"):
            return bool(_SECTION.fullmatch(line))
    return False


def _value(raw: str) -> str:
    if raw.startswith("["):
        # Only accept a flat list. BaseLoader preserves tokens like ON and 001.
        fields = yaml.load(raw, Loader=yaml.BaseLoader)
        if not isinstance(fields, list) or not all(
            isinstance(v, str) and v.isprintable() for v in fields
        ):
            raise ValueError
        return shlex.join(fields)
    if raw.startswith(("!", "*", "&", "{")):
        raise ValueError
    values = shlex.split(raw, comments=True)
    return shlex.join(values)


def _convert(text: str) -> str:
    lines = text.splitlines()
    output: list[str] = []
    stack: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        row = raw.strip()
        if not row or row.startswith("#") or row in ("---", "..."):
            if not stack and row.startswith("#"):
                output.append(row)
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        try:
            if raw.lstrip(" ").startswith("\t"):
                raise ValueError
            while stack and stack[-1][0] >= indent:
                output.append(stack.pop()[1])
            if not stack and (indent or not _SECTION.fullmatch(row)):
                raise ValueError
            if row.startswith("- ") and row.endswith(":"):
                if stack[-1][1] != "end":
                    raise ValueError
                name, = shlex.split(row[2:-1])
                if not name:
                    raise ValueError
                output.append("edit " + shlex.quote(name))
                stack.append((indent, "next"))
                continue
            match = _FIELD.fullmatch(row)
            if not match:
                raise ValueError
            key, value = match.groups()
            if value is None:
                output.append("config " + key.replace("_", " "))
                stack.append((indent, "end"))
                continue
            if value in {"|", "|-", "|+", ">", ">-", ">+"}:
                parts = []
                while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent):
                    parts.append(lines[i].strip())
                    i += 1
                encoded = shlex.quote((" " if value.startswith(">") else "\n").join(parts))
            else:
                encoded = _value(value)
            if encoded:
                output.append(f"set {key.replace('_', '-')} {encoded}")
        except (ValueError, yaml.YAMLError, RecursionError):
            raise ValueError(f"Invalid FortiOS YAML at line {i}") from None
    output.extend(end for _, end in reversed(stack))
    return "\n".join(output)


def config_text(text: str) -> str:
    text = text.removeprefix("\ufeff")
    return _convert(text) if is_yaml_export(text) else text


def logical_lines(text: str) -> list[str]:
    """Do not interpret embedded HTML, certificate or comment lines as CLI commands."""
    lines = iter(config_text(text).splitlines())
    result = []
    for line in lines:
        match = _MULTI.match(line)
        if match:
            quote = match[1]
            quotes = re.compile(r"(?<!\\)" + quote)
            if len(quotes.findall(line)) % 2:
                chunks = [line]
                for following in lines:
                    chunks.append(following)
                    if len(quotes.findall(following)) % 2:
                        break
                line = "\n".join(chunks)
        result.append(line)
    return result
