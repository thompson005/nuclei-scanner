"""Deduplicate templates by id or similar name+tags; keep highest severity."""

from __future__ import annotations

import logging
from collections import defaultdict
from pathlib import Path

from .parser import ParsedTemplate, severity_rank

logger = logging.getLogger(__name__)


def _tag_jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


def _similar_name_tags(a: ParsedTemplate, b: ParsedTemplate) -> bool:
    if a.normalized_name != b.normalized_name:
        return False
    return _tag_jaccard(a.tag_set, b.tag_set) >= 0.5


def dedupe_templates(parsed: list[ParsedTemplate]) -> list[ParsedTemplate]:
    """
    Remove duplicates:
    - same template_id (keep highest severity; tie-breaker: shorter path string)
    - different id but same normalized name + tag Jaccard >= 0.5 (keep highest severity)
    """
    by_id: dict[str, ParsedTemplate] = {}
    for t in parsed:
        key = t.template_id.lower()
        existing = by_id.get(key)
        if existing is None:
            by_id[key] = t
        else:
            if severity_rank(t.severity) > severity_rank(existing.severity):
                by_id[key] = t
            elif severity_rank(t.severity) == severity_rank(existing.severity):
                if len(str(t.path)) < len(str(existing.path)):
                    by_id[key] = t

    id_list = list(by_id.values())
    n = len(id_list)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i in range(n):
        for j in range(i + 1, n):
            if _similar_name_tags(id_list[i], id_list[j]):
                union(i, j)

    components: dict[int, list[ParsedTemplate]] = defaultdict(list)
    for i in range(n):
        components[find(i)].append(id_list[i])

    result: list[ParsedTemplate] = []
    for comp in components.values():
        best = max(
            comp,
            key=lambda t: (severity_rank(t.severity), -len(str(t.path))),
        )
        result.append(best)

    logger.info(
        "Dedupe: %d parsed -> %d unique ids -> %d after name/tag merge",
        len(parsed),
        len(id_list),
        len(result),
    )
    return sorted(result, key=lambda t: t.path.as_posix())


def relpath_for_output(template_path: Path, base: Path) -> str:
    try:
        return template_path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return template_path.resolve().as_posix()
