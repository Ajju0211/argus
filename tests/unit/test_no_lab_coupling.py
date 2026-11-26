"""Unit Test for Zero Lab Coupling in Generic Modules (EA-06)."""

import re
from pathlib import Path


def test_no_lab_coupling_in_generic_modules():
    """Generic engine, core, and integrations modules must contain zero lab identifiers (EA-06)."""
    repo_root = Path(__file__).resolve().parent.parent.parent

    target_dirs = [
        repo_root / "core",
        repo_root / "integrations",
        repo_root / "engine",
    ]

    forbidden_patterns = [
        re.compile(r"mock-target-lab", re.IGNORECASE),
        re.compile(r"Apache/2\.4\.49"),
    ]

    violations: list[str] = []

    for d in target_dirs:
        for py_file in d.rglob("*.py"):
            # Exclude simulation / mock packages
            if "simulation" in py_file.parts or "__pycache__" in py_file.parts:
                continue
            content = py_file.read_text(encoding="utf-8")
            for pattern in forbidden_patterns:
                matches = pattern.findall(content)
                if matches:
                    violations.append(f"{py_file.relative_to(repo_root)}: matched {pattern.pattern}")

    assert not violations, f"Found lab couplings in generic codebase modules: {violations}"

