"""Controls first, then one verdict per variant.

survives      the patched build still breaks: a lead, not yet a finding to report
closed        the vulnerable build breaks and the patched build does not
held          neither build breaks
rejected      a build refused the input as malformed, so it tested nothing
inconclusive  a timeout, or a crash that did not repeat
"""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .case import Case, CaseError
from .expand import Variant, expand
from .observe import Observation, observe

VERDICTS = ("survives", "closed", "held", "rejected", "inconclusive")
CONFIRMATIONS = 3


@dataclass(frozen=True)
class Result:
    variant: Variant
    verdict: str
    observed: dict[str, Observation]      # role -> what that build did


@dataclass
class Hunt:
    case: Case
    results: list[Result] = field(default_factory=list)

    def count(self) -> Counter:
        return Counter(r.verdict for r in self.results)

    @property
    def survivors(self) -> list[Result]:
        return [r for r in self.results if r.verdict == "survives"]

    @property
    def exit_code(self) -> int:
        """0 the fix held, 1 survivors, 2 the search did not finish its job."""
        if self.survivors:
            return 1
        return 2 if self.count()["inconclusive"] else 0


def verdict(observed: dict[str, Observation]) -> str:
    before, after = observed["vulnerable"], observed["patched"]
    if after.violated:
        return "survives"
    statuses = {before.status, after.status}
    if "inconclusive" in statuses:
        return "inconclusive"
    if before.violated:
        return "closed"
    return "rejected" if "rejected" in statuses else "held"


class Runner:
    def __init__(self, case: Case, builds: Path):
        self.case = case
        self.paths = {role: builds / name for role, name in case.builds.items()}
        for role, path in self.paths.items():
            if not path.is_dir():
                raise CaseError(f"{role} build not found at {path}")

    def one(self, role: str, content: str) -> Observation:
        return observe(self.case.argv, self.paths[role], content,
                       self.case.timeout_s, self.case.rejected)

    def controls(self, seed: Variant) -> None:
        """A search whose instruments are broken must not report a result."""
        for role in self.paths:
            got = self.one(role, self.case.benign)
            if got.status != "ok":
                raise CaseError(f"benign control on {role}: {got.status} {got.signature}")
        if not self.one("vulnerable", seed.content).violated:
            raise CaseError("the seed does not reproduce on the vulnerable build")
        for role in self.paths.keys() - {"vulnerable"}:
            got = self.one(role, seed.content)
            if got.status != "ok":
                raise CaseError(f"the seed is not fixed on {role}: {got.status} {got.signature}")

    def judge(self, variant: Variant) -> Result:
        observed = {role: self.one(role, variant.content) for role in self.paths}
        first = verdict(observed)
        if first == "survives":
            again = [self.one("patched", variant.content) for _ in range(CONFIRMATIONS - 1)]
            if any(o != observed["patched"] for o in again):
                first = "inconclusive"
        return Result(variant, first, observed)


def hunt(case: Case, builds: Path, workers: int = 4) -> Hunt:
    variants = expand(case)
    runner = Runner(case, builds)
    runner.controls(variants[0])
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return Hunt(case, list(pool.map(runner.judge, variants)))
