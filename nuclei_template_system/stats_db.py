"""SQLite persistence for template success/false-positive tracking."""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)


class TemplateStatsStore:
    """template_stats: template_id, success_count, false_positive_count, last_used"""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def init(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS template_stats (
                    template_id TEXT PRIMARY KEY,
                    success_count INTEGER NOT NULL DEFAULT 0,
                    false_positive_count INTEGER NOT NULL DEFAULT 0,
                    last_used TEXT
                )
                """
            )
            conn.commit()
        logger.debug("Stats DB ready at %s", self.db_path)

    def get_row(self, template_id: str) -> tuple[int, int, str | None]:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute(
                "SELECT success_count, false_positive_count, last_used "
                "FROM template_stats WHERE template_id = ?",
                (template_id,),
            )
            row = cur.fetchone()
        if row is None:
            return 0, 0, None
        return int(row[0]), int(row[1]), row[2]

    def historical_score(self, template_id: str) -> float:
        """0-100: higher when successes dominate over FPs."""
        s, fp, _ = self.get_row(template_id)
        total = s + fp
        if total == 0:
            return 50.0
        return 100.0 * (s / total)

    def record_success(self, template_id: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO template_stats (template_id, success_count, false_positive_count, last_used)
                VALUES (?, 1, 0, ?)
                ON CONFLICT(template_id) DO UPDATE SET
                    success_count = success_count + 1,
                    last_used = excluded.last_used
                """,
                (template_id, now),
            )
            conn.commit()

    def record_false_positive(self, template_id: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO template_stats (template_id, success_count, false_positive_count, last_used)
                VALUES (?, 0, 1, ?)
                ON CONFLICT(template_id) DO UPDATE SET
                    false_positive_count = false_positive_count + 1,
                    last_used = excluded.last_used
                """,
                (template_id, now),
            )
            conn.commit()

    def touch_used(self, template_id: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO template_stats (template_id, success_count, false_positive_count, last_used)
                VALUES (?, 0, 0, ?)
                ON CONFLICT(template_id) DO UPDATE SET last_used = excluded.last_used
                """,
                (template_id, now),
            )
            conn.commit()
