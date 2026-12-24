"""A known bug, described as data.

A case names the commands it runs, so loading one from a stranger is running a
stranger's code. Only point the runner at cases you have read.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

SCHEMA = "apatea-case/v1"
SLOT = re.compile(r"<<([a-z][a-z0-9_]*)>>")
DISCLOSURE = ("public", "undisclosed")
ROLES = ("vulnerable", "patched", "reference")
REPO_ROOT = Path(__file__).resolve().parents[3]


class CaseError(ValueError):
    """The case cannot support a meaningful search."""


@dataclass(frozen=True)
class Axis:
    """One way the trigger may differ, and why the defect should survive it."""

    slot: str
    claim: str
    seed: str
    values: dict[str, str]


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    disclosure: str
    references: tuple[str, ...]
    template: str
    benign: str
    rejected: re.Pattern[str] | None
    argv: tuple[str, ...]
    timeout_s: float
    max_variants: int
    builds: dict[str, str]
    axes: tuple[Axis, ...]


def inside_checkout(path: Path) -> bool:
    """True when `path` is in this repository, which is public."""
    return path.resolve().is_relative_to(REPO_ROOT)


def _axis(raw: dict) -> Axis:
    axis = Axis(raw["slot"], raw["claim"].strip(), raw["seed"], dict(raw["values"]))
    if not axis.claim:
        raise CaseError(f"axis {axis.slot!r} does not say why the defect should survive it")
    if axis.seed not in axis.values:
        raise CaseError(f"axis {axis.slot!r} seed {axis.seed!r} is not one of its values")
    if len(axis.values) < 2:
        raise CaseError(f"axis {axis.slot!r} varies nothing")
    return axis


def _check(case: Case, path: Path) -> None:
    if case.disclosure not in DISCLOSURE:
        raise CaseError(f"disclosure must be one of {DISCLOSURE}")
    if case.disclosure == "undisclosed" and inside_checkout(path):
        raise CaseError("an undisclosed case may not live in this public repository")
    slots = [a.slot for a in case.axes]
    if not slots or len(set(slots)) != len(slots):
        raise CaseError("a case needs at least one axis, and each slot only once")
    if set(SLOT.findall(case.template)) != set(slots):
        raise CaseError("template slots and axes do not match")
    if not {"vulnerable", "patched"} <= set(case.builds) <= set(ROLES):
        raise CaseError("builds need vulnerable and patched, plus optionally reference")
    if len(set(case.builds.values())) != len(case.builds):
        raise CaseError("two roles name the same build")
    if not case.argv or "{build}" not in case.argv[0]:
        raise CaseError("argv must start with a program under {build}")
    if case.timeout_s <= 0 or case.max_variants <= 0:
        raise CaseError("timeout_s and max_variants must be positive")


def load(path: Path) -> Case:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        if raw.get("schema") != SCHEMA:
            raise CaseError(f"schema must be {SCHEMA}")
        source, run = raw["input"], raw["run"]
        case = Case(
            id=raw["id"], title=raw["title"], disclosure=raw["disclosure"],
            references=tuple(raw["references"]),
            template=source["template"], benign=source["benign"],
            rejected=re.compile(source["rejected"]) if source.get("rejected") else None,
            argv=tuple(run["argv"]), timeout_s=float(run["timeout_s"]),
            max_variants=int(run["max_variants"]),
            builds=dict(raw["builds"]), axes=tuple(_axis(a) for a in raw["axis"]),
        )
    except KeyError as exc:
        raise CaseError(f"missing field {exc}") from exc
    except (OSError, tomllib.TOMLDecodeError, re.error) as exc:
        raise CaseError(str(exc)) from exc
    _check(case, path)
    return case
