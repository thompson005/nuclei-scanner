"""Context-aware scoring for template ordering."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

from .classifier import ClassificationResult, TemplateClassifier
from .parser import ParsedTemplate
from .stats_db import TemplateStatsStore

logger = logging.getLogger(__name__)

SEVERITY_WEIGHTS = {
    "critical": 100.0,
    "high": 80.0,
    "medium": 50.0,
    "low": 20.0,
    "info": 10.0,
    "unknown": 10.0,
}


def _norm_tech(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", s.lower())


@dataclass
class ScoredTemplate:
    template: ParsedTemplate
    classification: ClassificationResult
    score: float
    severity_component: float
    context_component: float
    tag_component: float
    historical_component: float


class ScoringEngine:
    """
    score =
      severity_weight * 0.4 +
      context_match * 0.3 +
      tag_match * 0.2 +
      historical_score * 0.1
    All subcomponents on 0-100 scale before weighting.
    """

    def __init__(
        self,
        classifier: TemplateClassifier,
        stats: TemplateStatsStore | None = None,
    ) -> None:
        self.classifier = classifier
        self.stats = stats

    def score_template(
        self,
        t: ParsedTemplate,
        classification: ClassificationResult,
        context: dict[str, Any],
    ) -> ScoredTemplate:
        sev = SEVERITY_WEIGHTS.get(t.severity.lower(), 10.0)
        ctx = self._context_match(t, classification, context)
        tag_m = self._tech_tag_match(t, context)
        hist = 50.0
        if self.stats is not None:
            hist = self.stats.historical_score(t.template_id)

        total = (
            sev * 0.4
            + ctx * 0.3
            + tag_m * 0.2
            + hist * 0.1
        )
        return ScoredTemplate(
            template=t,
            classification=classification,
            score=round(total, 4),
            severity_component=sev,
            context_component=ctx,
            tag_component=tag_m,
            historical_component=hist,
        )

    def _context_match(
        self,
        t: ParsedTemplate,
        cl: ClassificationResult,
        context: dict[str, Any],
    ) -> float:
        """Rule-based 0-100 from context.json (deterministic boosts)."""
        pts = 0.0
        max_pts = 0.0

        def add(active: bool, rule_matches: bool, weight: float) -> None:
            nonlocal pts, max_pts
            if not active:
                return
            max_pts += weight
            if rule_matches:
                pts += weight

        add(
            bool(context.get("auth")),
            "auth" in cl.categories,
            30.0,
        )
        add(
            bool(context.get("api")),
            "api" in cl.categories,
            30.0,
        )

        cloud = context.get("cloud")
        cloud_s = str(cloud).strip() if cloud is not None else ""
        blob = f"{' '.join(t.tags)} {t.template_id} {t.description}".lower()
        cloud_match = False
        if cloud_s and "cloud" in cl.categories:
            c = cloud_s.lower()
            if c == "gcp" and any(
                x in blob for x in ("gcp", "google", "firebase", "gce", "gke")
            ):
                cloud_match = True
            elif c == "aws" and any(x in blob for x in ("aws", "amazon", "s3", "ec2", "lambda")):
                cloud_match = True
            elif c == "azure" and "azure" in blob:
                cloud_match = True
            elif c and c in blob:
                cloud_match = True
        add(bool(cloud_s), cloud_match, 30.0)

        params = context.get("params") or []
        if isinstance(params, str):
            params = [params]
        params_l = [str(p).lower() for p in params]
        redirect_ctx = "redirect" in params_l
        add(
            redirect_ctx,
            self.classifier.is_open_redirect_template(t),
            30.0,
        )

        if max_pts <= 0:
            return 50.0
        return min(100.0, 50.0 + 50.0 * (pts / max_pts))

    def _tech_tag_match(self, t: ParsedTemplate, context: dict[str, Any]) -> float:
        tech = context.get("tech_stack") or []
        if isinstance(tech, str):
            tech = [tech]
        if not tech:
            return 45.0

        normalized_tech = {_norm_tech(str(x)) for x in tech if str(x).strip()}
        hay = " ".join(
            [
                " ".join(t.tags),
                t.template_id,
                t.name,
                t.description[:2000],
            ]
        ).lower()
        hay_compact = re.sub(r"[^a-z0-9]+", "", hay)

        tech_list = [str(x).strip() for x in tech if str(x).strip()]
        if not tech_list:
            return 45.0

        hits = 0
        for raw in tech_list:
            r = raw.lower()
            rcompact = _norm_tech(raw)
            if len(rcompact) >= 3 and rcompact in hay_compact:
                hits += 1
            elif r in hay:
                hits += 1

        ratio = hits / len(tech_list)
        return min(100.0, 30.0 + 70.0 * ratio)
