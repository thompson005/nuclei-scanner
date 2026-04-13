"""
Robust JSON file loading for pipeline artifacts (JSON arrays, objects, JSONL, corrupted merges).
"""
from __future__ import annotations

import json
import os


def load_json_flexible(path: str):
    """
    Load JSON from disk. Handles:
    - Single JSON array or object
    - JSONL (one JSON value per line)
    - Multiple concatenated arrays (e.g. repeated whatweb runs) → merged list
    - Single object → [object] when a list is needed downstream
    Returns list OR dict OR empty list on total failure.
    """
    if not path or not os.path.isfile(path):
        return []

    try:
        raw = open(path, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        return []

    text = raw.strip()
    if not text:
        return []

    # Try whole-file parse
    try:
        data = json.loads(text)
        return _normalize_top(data)
    except json.JSONDecodeError:
        pass

    # Line-by-line (JSONL + repeated one-line arrays)
    merged: list = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            chunk = json.loads(line)
            if isinstance(chunk, list):
                merged.extend(chunk)
            elif isinstance(chunk, dict):
                merged.append(chunk)
        except json.JSONDecodeError:
            continue

    if merged:
        return merged

    # Bracket-scan: pull out top-level [...] segments (repair "[]\n[]\n")
    segments: list[str] = []
    depth = 0
    start = None
    for i, ch in enumerate(text):
        if ch == "[":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0 and start is not None:
                segments.append(text[start : i + 1])
                start = None

    for seg in segments:
        try:
            chunk = json.loads(seg)
            if isinstance(chunk, list):
                merged.extend(chunk)
            elif isinstance(chunk, dict):
                merged.append(chunk)
        except json.JSONDecodeError:
            continue

    return merged if merged else []


def _normalize_top(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data
    return []


def as_list(data) -> list:
    """Coerce load_json_flexible / json.load result to a list for iteration."""
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []


def load_jsonl(path: str) -> list[dict]:
    """Nuclei -jsonl output: one JSON object per line."""
    results: list[dict] = []
    if not path or not os.path.isfile(path):
        return results
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                    if isinstance(row, dict):
                        results.append(row)
                except json.JSONDecodeError:
                    continue
    except OSError:
        pass
    return results
