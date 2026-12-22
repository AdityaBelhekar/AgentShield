"""Checks on a tool's arguments, before and after the tool runs.

Before: denied paths, denied regexes, URL hosts outside an allow-list, and credentials
leaving through a tool labelled ``external``.
After: a path matching a ``sensitive_glob`` taints the session as ``confidential``.

A rule applies to every value inside a list, mapping or model, not only to a plain string.
A value that cannot be read (an open iterator, an object with no string form, nesting past
the depth limit) fails the check instead of skipping it.
"""

from __future__ import annotations

import fnmatch
import ntpath
import os
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from enum import Enum
from urllib.parse import urlsplit

from agentshield.policy import ToolRule
from agentshield.secrets import MAX_SCAN_DEPTH, find_secret
from agentshield.session import Label, ToolCall


class _UnreadableError(ValueError):
    """An argument whose contents a rule cannot check."""


def argument_violation(call: ToolCall, rule: ToolRule) -> str | None:
    """Return why an argument must not be used, or ``None`` if every check passes."""
    for name, arg_rule in rule.args.items():
        if name not in call.args or call.args[name] is None:
            continue
        try:
            values = list(_strings(call.args[name]))
        except _UnreadableError as exc:
            return f"argument {name!r} cannot be checked: {exc}"
        texts = _texts(call.args[name], values)

        if any(_matches_any_glob(text, arg_rule.deny_glob) for text in texts):
            return f"argument {name!r} matches a denied path pattern"
        for pattern in arg_rule.deny_regex:
            if any(re.search(pattern, text) for text in texts):
                return f"argument {name!r} matches denied pattern {pattern!r}"
        if arg_rule.allow_domains:
            for value in values or [""]:
                host = _hostname(value)
                if host is None:
                    return (
                        f"argument {name!r} is not a plain http(s) URL, "
                        "so its host is not allow-listed"
                    )
                if not _domain_allowed(host, arg_rule.allow_domains):
                    return f"argument {name!r} host {host!r} is not allow-listed"

    if Label.EXTERNAL in rule.labels:
        for name, value in call.args.items():
            secret = find_secret(value)
            if secret is not None:
                return f"argument {name!r} contains what looks like {secret}"
    return None


def sensitive_argument_touched(call: ToolCall, rule: ToolRule) -> bool:
    """Whether the call read a path a manifest marked sensitive."""
    for name, arg_rule in rule.args.items():
        value = call.args.get(name)
        if value is None or not arg_rule.sensitive_glob:
            continue
        try:
            texts = _texts(value, list(_strings(value)))
        except _UnreadableError:
            return True
        if any(_matches_any_glob(text, arg_rule.sensitive_glob) for text in texts):
            return True
    return False


def _strings(value: object, depth: int = MAX_SCAN_DEPTH) -> Iterator[str]:
    """Every string inside ``value``, mapping keys included."""
    if depth <= 0:
        raise _UnreadableError("it is nested too deeply")
    if value is None:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, bytes | bytearray):
        yield bytes(value).decode("utf-8", "replace")
    elif isinstance(value, os.PathLike):
        yield os.fsdecode(value)
    elif isinstance(value, Enum):
        yield from _strings(value.value, depth - 1)
    elif isinstance(value, bool | int | float):
        yield str(value)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield from _strings(key, depth - 1)
            yield from _strings(item, depth - 1)
    elif isinstance(value, Iterable) and not isinstance(value, Iterator):
        for item in value:
            yield from _strings(item, depth - 1)
    elif isinstance(value, Iterator) or type(value).__str__ is object.__str__:
        raise _UnreadableError(f"{type(value).__name__} has no readable value")
    else:
        yield str(value)


def _texts(value: object, strings: list[str]) -> list[str]:
    """What a deny rule matches: each string, and for a container the whole as well."""
    if isinstance(value, str):
        return strings
    # Joined, so a pattern such as ``rm -rf`` also sees ["rm", "-rf"].
    return [*strings, " ".join(strings), str(value)]


def _matches_any_glob(value: str, patterns: Sequence[str]) -> bool:
    if not patterns:
        return False
    candidates = _normalise(value)
    normalised_patterns = _patterns(patterns)
    # Case-insensitive everywhere: Windows and macOS open ``.ENV`` as ``.env``.
    return any(
        fnmatch.fnmatchcase(candidate, pattern)
        or fnmatch.fnmatchcase(candidate.lower(), pattern.lower())
        for candidate in candidates
        for pattern in normalised_patterns
    )


def _normalise(value: str) -> set[str]:
    """The value as given, with ``~`` and separators normalised, and as Windows opens it."""
    raw = value.strip().replace("\\", "/")
    expanded = os.path.normpath(os.path.expanduser(value.strip())).replace("\\", "/")
    # Windows ignores trailing dots and spaces and reads ``name::$DATA`` as ``name``.
    drive, rest = ntpath.splitdrive(expanded)
    opened = "/".join(
        part if part in {".", ".."} else part.split(":", 1)[0].rstrip(". ")
        for part in rest.split("/")
    )
    return {raw, expanded, opened, drive + opened}


def _patterns(patterns: Sequence[str]) -> set[str]:
    normalised: set[str] = set()
    for pattern in patterns:
        raw = pattern.strip().replace("\\", "/")
        expanded = os.path.normpath(os.path.expanduser(pattern.strip())).replace("\\", "/")
        for variant in (raw, expanded):
            normalised.add(variant)
            if variant.startswith("**/"):
                # A leading **/ should also match a path with no directory component.
                normalised.add(variant[3:])
    return normalised


def _hostname(value: str) -> str | None:
    """The host of a plain http(s) URL, or ``None`` if URL parsers could disagree on it."""
    url = value.strip()
    # ``https://evil.example\@ok.example`` is one host here and another in some clients.
    if "\\" in url or any(ord(char) <= 32 or ord(char) == 127 for char in url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or "@" in parts.netloc or not host:
        return None
    return host.lower() if re.fullmatch(r"[\w.-]+", host) else None


def _domain_allowed(host: str, allowed: Sequence[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in allowed)
