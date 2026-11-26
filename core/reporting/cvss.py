"""Deterministic CVSS 3.1 Base Score Calculator for ARGUS (RP-01).

Implements the official FIRST CVSS v3.1 specification algorithm with zero external
dependencies, providing vector parsing, validation, base score calculation, and
severity level bucketing aligned with ARGUS SeverityLevel contracts.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

from packages.contracts.findings import SeverityLevel

# Metric Weights per FIRST CVSS v3.1 Specification
AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHTS = {"L": 0.77, "H": 0.44}
PR_WEIGHTS = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},
}
UI_WEIGHTS = {"N": 0.85, "R": 0.62}
CIA_WEIGHTS = {"N": 0.0, "L": 0.22, "H": 0.56}

VECTOR_PATTERN = re.compile(
    r"^CVSS:3\.1"
    r"/AV:(?P<AV>[NALP])"
    r"/AC:(?P<AC>[LH])"
    r"/PR:(?P<PR>[NLH])"
    r"/UI:(?P<UI>[NR])"
    r"/S:(?P<S>[UC])"
    r"/C:(?P<C>[NLH])"
    r"/I:(?P<I>[NLH])"
    r"/A:(?P<A>[NLH])$"
)


def cvss_roundup(val: float) -> float:
    """Official CVSS v3.1 Appendix A Floating Point Roundup Algorithm.

    Rounds up to the nearest single decimal place.
    """
    int_input = round(val * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def score_to_severity(score: float) -> SeverityLevel:
    """Maps a numeric CVSS 3.1 base score to the ARGUS SeverityLevel bucket."""
    if score <= 0.0:
        return SeverityLevel.INFORMATIONAL
    if score < 4.0:
        return SeverityLevel.LOW
    if score < 7.0:
        return SeverityLevel.MEDIUM
    if score < 9.0:
        return SeverityLevel.HIGH
    return SeverityLevel.CRITICAL


@dataclass(frozen=True)
class CVSSResult:
    """Structured CVSS 3.1 calculation result."""

    score: float
    severity: SeverityLevel
    vector: str
    valid: bool
    metrics: dict[str, str]
    error: str | None = None


class CVSSCalculator:
    """Deterministic CVSS 3.1 Calculator (RP-01)."""

    @classmethod
    def parse_vector(cls, vector: str) -> dict[str, str] | None:
        """Parses and validates a standard CVSS 3.1 vector string."""
        if not vector or not isinstance(vector, str):
            return None
        m = VECTOR_PATTERN.match(vector.strip())
        if not m:
            return None
        return m.groupdict()

    @classmethod
    def calculate_base_score(
        cls,
        av: str,
        ac: str,
        pr: str,
        ui: str,
        s: str,
        c: str,
        i: str,
        a: str,
    ) -> float:
        """Calculates CVSS 3.1 base score from individual validated metric codes."""
        av_w = AV_WEIGHTS[av]
        ac_w = AC_WEIGHTS[ac]
        pr_w = PR_WEIGHTS[s][pr]
        ui_w = UI_WEIGHTS[ui]
        c_w = CIA_WEIGHTS[c]
        i_w = CIA_WEIGHTS[i]
        a_w = CIA_WEIGHTS[a]

        # Impact Sub-Score (ISS)
        iss = 1.0 - ((1.0 - c_w) * (1.0 - i_w) * (1.0 - a_w))

        if s == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        exploitability = 8.22 * av_w * ac_w * pr_w * ui_w

        if impact <= 0:
            return 0.0

        if s == "U":
            return cvss_roundup(min(impact + exploitability, 10.0))
        return cvss_roundup(min(1.08 * (impact + exploitability), 10.0))

    @classmethod
    def calculate_from_vector(cls, vector: str) -> CVSSResult:
        """Parses a vector string and calculates the CVSS 3.1 score and severity."""
        metrics = cls.parse_vector(vector)
        if not metrics:
            return CVSSResult(
                score=0.0,
                severity=SeverityLevel.INFORMATIONAL,
                vector=vector or "",
                valid=False,
                metrics={},
                error="Invalid CVSS 3.1 vector format",
            )

        score = cls.calculate_base_score(
            av=metrics["AV"],
            ac=metrics["AC"],
            pr=metrics["PR"],
            ui=metrics["UI"],
            s=metrics["S"],
            c=metrics["C"],
            i=metrics["I"],
            a=metrics["A"],
        )
        sev = score_to_severity(score)
        canonical_vector = (
            f"CVSS:3.1/AV:{metrics['AV']}/AC:{metrics['AC']}/PR:{metrics['PR']}"
            f"/UI:{metrics['UI']}/S:{metrics['S']}/C:{metrics['C']}"
            f"/I:{metrics['I']}/A:{metrics['A']}"
        )
        return CVSSResult(
            score=score,
            severity=sev,
            vector=canonical_vector,
            valid=True,
            metrics=metrics,
        )

