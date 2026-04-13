"""Phase assignment, sorted JSON, and nuclei-oriented artifacts."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .dedupe import relpath_for_output
from .parser import ParsedTemplate
from .scoring import ScoredTemplate

logger = logging.getLogger(__name__)


class ExecutionPlanner:
    """Build sorted_templates.json, phase list files, and nuclei command hints."""

    def __init__(self, templates_root: Path, output_dir: Path) -> None:
        self.templates_root = templates_root.resolve()
        self.output_dir = output_dir.resolve()

    def plan(
        self,
        scored: list[ScoredTemplate],
    ) -> dict[str, Any]:
        self.output_dir.mkdir(parents=True, exist_ok=True)

        by_phase: dict[int, list[ScoredTemplate]] = {1: [], 2: [], 3: []}
        for st in scored:
            ph = st.classification.primary_phase
            if ph not in by_phase:
                ph = 3
            by_phase[ph].append(st)

        for ph in by_phase:
            by_phase[ph].sort(key=lambda x: (-x.score, x.template.path.as_posix()))

        sorted_all = sorted(scored, key=lambda x: (-x.score, x.template.path.as_posix()))

        sorted_payload = [self._json_record(st) for st in sorted_all]
        sorted_path = self.output_dir / "sorted_templates.json"
        sorted_path.write_text(
            json.dumps(sorted_payload, indent=2, sort_keys=False),
            encoding="utf-8",
        )

        phase_specs = [
            (1, "phase1.txt", by_phase[1]),
            (2, "phase2.txt", by_phase[2]),
            (3, "phase3.txt", by_phase[3]),
        ]
        for _, fname, items in phase_specs:
            p = self.output_dir / fname
            lines = [
                relpath_for_output(st.template.path, self.templates_root)
                for st in items
            ]
            p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
            logger.info("Wrote %s (%d templates)", p, len(lines))

        commands_path = self.output_dir / "nuclei_commands.txt"
        commands_path.write_text(self._nuclei_commands_text(), encoding="utf-8")

        summary = {
            "sorted_templates_json": str(sorted_path),
            "phase_counts": {str(k): len(v) for k, v in by_phase.items()},
            "total_scored": len(scored),
        }
        logger.info("Planning complete: %s", summary)
        return summary

    def _json_record(self, st: ScoredTemplate) -> dict[str, Any]:
        t = st.template
        rel = relpath_for_output(t.path, self.templates_root)
        return {
            "path": rel,
            "id": t.template_id,
            "name": t.name,
            "severity": t.severity,
            "tags": list(t.tags),
            "description": t.description[:500],
            "categories": sorted(st.classification.categories),
            "phase": st.classification.primary_phase,
            "score": st.score,
            "score_breakdown": {
                "severity": st.severity_component,
                "context_match": st.context_component,
                "tag_match": st.tag_component,
                "historical": st.historical_component,
            },
        }

    @staticmethod
    def _nuclei_commands_text() -> str:
        return (
            "# Nuclei does not treat a plain .txt file as a template list for -t.\n"
            "# Use the bundled helper to expand paths into repeated -t flags:\n"
            "#   python -m nuclei_template_system.run_nuclei --phase 1 --targets targets.txt\n"
            "# Or (Unix) build args: while read -r p; do args+=(-t \"$p\"); done < phase1.txt\n"
            "\n"
            "# Reference rate limits (run via run_nuclei helper):\n"
            "# Phase 1: nuclei ... -rl 200 -c 50\n"
            "# Phase 2: nuclei ... -rl 150 -c 40\n"
            "# Phase 3: nuclei ... -rl 100 -c 30\n"
        )
