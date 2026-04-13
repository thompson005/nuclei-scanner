"""Parse Nuclei YAML templates into structured records."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

import yaml

logger = logging.getLogger(__name__)


@dataclass
class ParsedTemplate:
    """Normalized fields extracted from a Nuclei template file."""

    path: Path
    template_id: str
    name: str
    severity: str
    tags: tuple[str, ...]
    description: str
    raw_info: dict[str, Any] = field(default_factory=dict)

    @property
    def normalized_name(self) -> str:
        return " ".join(self.name.lower().split())

    @property
    def tag_set(self) -> frozenset[str]:
        return frozenset(t.lower() for t in self.tags if t)


class TemplateParser:
    """Load YAML files and extract id, name, severity, tags, description."""

    def __init__(self, templates_dir: Path) -> None:
        self.templates_dir = templates_dir.resolve()

    def iter_yaml_files(self) -> Iterator[Path]:
        if not self.templates_dir.is_dir():
            logger.warning("Templates directory does not exist: %s", self.templates_dir)
            return
        for p in sorted(self.templates_dir.rglob("*.yaml")):
            yield p
        for p in sorted(self.templates_dir.rglob("*.yml")):
            yield p

    def parse_file(self, path: Path) -> ParsedTemplate | None:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            logger.debug("Skip unreadable file %s: %s", path, e)
            return None
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as e:
            logger.warning("YAML error in %s: %s", path, e)
            return None
        if not isinstance(data, dict):
            return None

        template_id = self._as_str(data.get("id"), "unknown")
        info = data.get("info")
        info_dict: dict[str, Any] = info if isinstance(info, dict) else {}

        name = self._as_str(info_dict.get("name"), template_id)
        severity = self._normalize_severity(
            info_dict.get("severity") or data.get("severity")
        )
        tags = self._parse_tags(info_dict.get("tags"))
        description = self._as_str(info_dict.get("description"), "")

        return ParsedTemplate(
            path=path.resolve(),
            template_id=template_id.strip(),
            name=name.strip() or template_id,
            severity=severity,
            tags=tags,
            description=description,
            raw_info=dict(info_dict),
        )

    def parse_all(self) -> list[ParsedTemplate]:
        out: list[ParsedTemplate] = []
        for path in self.iter_yaml_files():
            parsed = self.parse_file(path)
            if parsed is not None:
                out.append(parsed)
        logger.info("Parsed %d templates from %s", len(out), self.templates_dir)
        return out

    @staticmethod
    def _as_str(value: Any, default: str) -> str:
        if value is None:
            return default
        if isinstance(value, str):
            return value
        return str(value)

    @staticmethod
    def _normalize_severity(value: Any) -> str:
        if value is None:
            return "info"
        s = str(value).strip().lower()
        allowed = {"critical", "high", "medium", "low", "info", "unknown"}
        return s if s in allowed else "info"

    @staticmethod
    def _parse_tags(value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, list):
            parts = [str(x).strip() for x in value if str(x).strip()]
            return tuple(parts)
        if isinstance(value, str):
            parts = [p.strip() for p in value.replace(",", " ").split() if p.strip()]
            return tuple(parts)
        return (str(value).strip(),) if str(value).strip() else ()


def severity_rank(severity: str) -> int:
    order = {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "info": 1,
        "unknown": 0,
    }
    return order.get(severity.lower(), 1)
