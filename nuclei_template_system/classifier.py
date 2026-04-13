"""Rule-based Nuclei template categorization (no ML/AI)."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

from .parser import ParsedTemplate

logger = logging.getLogger(__name__)

# Phase membership
PHASE1 = frozenset({"exposure", "misconfig", "cloud"})
PHASE2 = frozenset({"auth", "api", "ssrf", "takeover"})
PHASE3 = frozenset({"xss", "sqli", "lfi", "rce", "fuzzing", "cve"})

ALL_CATEGORIES = frozenset(
    {
        "exposure",
        "misconfig",
        "auth",
        "api",
        "cloud",
        "takeover",
        "cve",
        "xss",
        "sqli",
        "ssrf",
        "lfi",
        "rce",
        "fuzzing",
    }
)


@dataclass
class ClassificationResult:
    categories: frozenset[str]
    primary_phase: int  # 1, 2, or 3
    matched_keywords: dict[str, tuple[str, ...]] = field(default_factory=dict)


class TemplateClassifier:
    """
    Assign categories using tags, id, name, and description keywords.
    Deterministic: first rule wins for documentation; categories are a set union.
    """

    TAG_RULES: list[tuple[str, frozenset[str]]] = [
        ("exposure", frozenset({"exposure", "disclosure", "leak", "config", "backup", "listing", "enum"})),
        ("misconfig", frozenset({"misconfig", "misconfiguration", "default", "debug", "verbose", "panel"})),
        ("auth", frozenset({"auth", "authentication", "login", "oauth", "jwt", "session", "bypass", "password", "sso", "saml"})),
        ("api", frozenset({"api", "graphql", "rest", "swagger", "openapi", "grpc"})),
        ("cloud", frozenset({"aws", "azure", "gcp", "cloud", "kubernetes", "k8s", "docker", "s3", "bucket", "firebase", "gce", "google"})),
        ("takeover", frozenset({"takeover", "dangling", "subdomain-takeover", "cname"})),
        ("cve", frozenset({"cve", "cnvd", "cwe"})),
        ("xss", frozenset({"xss", "cross-site-scripting", "dom-xss", "reflected-xss"})),
        ("sqli", frozenset({"sqli", "sql", "sql-injection"})),
        ("ssrf", frozenset({"ssrf", "server-side-request-forgery"})),
        ("lfi", frozenset({"lfi", "path-traversal", "traversal", "file-inclusion"})),
        ("rce", frozenset({"rce", "code-execution", "command-injection", "remote-code-execution"})),
        ("fuzzing", frozenset({"fuzz", "bruteforce", "brute-force", "fuzzing", "enumeration"})),
    ]

    TEXT_PATTERNS: list[tuple[str, tuple[re.Pattern[str], ...]]] = [
        ("exposure", (re.compile(r"\bbackup\b|\bexpose\b|\bleak\b|\bdisclosure\b", re.I),)),
        ("misconfig", (re.compile(r"\bmisconfig|\bdefault\s+(install|credential)|\bdebug\s+mode", re.I),)),
        ("auth", (re.compile(r"\bauth(entication)?\b|\bjwt\b|\boauth\b|\blogin\b|\bsession\b|\bpassword\b", re.I),)),
        ("api", (re.compile(r"\bapi\b|\bgraphql\b|\bopenapi\b|\bswagger\b|\brest\b", re.I),)),
        ("cloud", (re.compile(r"\bgcp\b|\bgoogle\s+cloud\b|\baws\b|\bazure\b|\bs3\b|\bfirebase\b|\bgke\b|\bkubernetes\b", re.I),)),
        ("takeover", (re.compile(r"\btakeover\b|\bdangling\b|\bcname\b", re.I),)),
        ("cve", (re.compile(r"\bcve-\d{4}-\d+\b", re.I),)),
        ("xss", (re.compile(r"\bxss\b|\bcross[- ]site\s+script", re.I),)),
        ("sqli", (re.compile(r"\bsqli\b|\bsql\s+inject", re.I),)),
        ("ssrf", (re.compile(r"\bssrf\b|\bserver[- ]side\s+request", re.I),)),
        ("lfi", (re.compile(r"\blfi\b|\bpath\s+traversal\b|\bdirectory\s+traversal\b|\bfile\s+inclusion\b", re.I),)),
        ("rce", (re.compile(r"\brce\b|\bremote\s+code\s+exec|\bcommand\s+inject", re.I),)),
        ("fuzzing", (re.compile(r"\bfuzz(ing)?\b|\bbrute[- ]?force\b", re.I),)),
    ]

    OPEN_REDIRECT_MARKERS = frozenset(
        {"open-redirect", "redirect", "oauth-misconfiguration", "url-redirection"}
    )

    def classify(self, t: ParsedTemplate) -> ClassificationResult:
        cats: set[str] = set()
        matched_kw: dict[str, tuple[str, ...]] = {}

        blob_tags = " ".join(t.tags).lower()
        blob_id = t.template_id.lower().replace("_", "-")
        blob_name = t.normalized_name
        blob_desc = t.description.lower()
        combined = f"{blob_tags} {blob_id} {blob_name} {blob_desc}"

        for cat, tag_set in self.TAG_RULES:
            hits = [x for x in t.tag_set if any(x == y or x.startswith(y + "-") for y in tag_set)]
            if hits:
                cats.add(cat)
                matched_kw[cat] = tuple(sorted(set(hits)))

        for cat, patterns in self.TEXT_PATTERNS:
            for pat in patterns:
                if pat.search(combined):
                    cats.add(cat)
                    prev = matched_kw.get(cat, ())
                    matched_kw[cat] = tuple(sorted(set(prev + (pat.pattern[:40],))))
                    break

        if not cats:
            cats.add("exposure")

        primary_phase = self._phase_for_categories(cats)
        return ClassificationResult(
            categories=frozenset(cats),
            primary_phase=primary_phase,
            matched_keywords={k: v for k, v in matched_kw.items() if k in cats},
        )

    def is_open_redirect_template(self, t: ParsedTemplate) -> bool:
        blob = f"{' '.join(t.tags)} {t.template_id} {t.name} {t.description}".lower()
        if any(m in blob for m in ("open-redirect", "open redirect", "unvalidated redirect")):
            return True
        for tag in t.tag_set:
            if tag in self.OPEN_REDIRECT_MARKERS and "open" in blob:
                return True
        return "redirect" in t.tag_set and ("open" in blob or "oauth" in blob)

    @staticmethod
    def _phase_for_categories(cats: set[str]) -> int:
        if cats & PHASE1:
            return 1
        if cats & PHASE2:
            return 2
        if cats & PHASE3:
            return 3
        return 1
