"""Data structures shared by all checks."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

PASS = "pass"
WARN = "warn"
FAIL = "fail"
INFO = "info"

STATUS_ORDER = {FAIL: 0, WARN: 1, INFO: 2, PASS: 3}


@dataclass
class Reference:
    title: str
    url: str


@dataclass
class CheckResult:
    id: str
    title: str
    status: str
    summary: str
    details: list[str] = field(default_factory=list)
    recommendation: str | None = None
    references: list[Reference] = field(default_factory=list)


@dataclass
class Category:
    key: str
    name: str
    description: str
    results: list[CheckResult] = field(default_factory=list)


def to_dict(obj) -> dict:
    return asdict(obj)
