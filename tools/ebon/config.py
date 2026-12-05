"""Shared sibling-only profile inheritance and current-build cache reader."""
from pathlib import Path


def profile_values(text):
    values = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith(("#", ";", "[")):
            continue
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or not key or key in values:
            raise ValueError(f"invalid or duplicate profile key at line {number}")
        values[key] = value.strip()
    return values


def load_profile(path, depth=0):
    if depth >= 8:
        raise ValueError("profile inheritance cycle or depth exceeds 8")
    path = Path(path)
    values = profile_values(path.read_text(encoding="utf-8-sig"))
    parent = values.pop("extends", None)
    if parent is None:
        return values
    if Path(parent).name != parent or parent in {".", ".."}:
        raise ValueError("extends must name a sibling profile")
    return {**load_profile(path.parent / parent, depth + 1), **values}


def current_build(path, digest):
    try:
        values = load_profile(path)
    except (OSError, ValueError):
        return {}
    if values.get("format") != "EbonCurrentBuild-v1" or values.get("exe_sha256") != digest:
        return {}
    return values
