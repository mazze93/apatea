"""What survived, and what was tried and did not.

The JSONL follows the text runner's rule: hashes, never payloads. Survivors'
inputs are written as separate files, because a lead nobody can replay is worth
nothing. Both go outside this repository.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ..report import content_hash
from .case import CaseError, inside_checkout
from .hunt import VERDICTS, Hunt, Result


def leads(hunt: Hunt) -> dict[str, list[Result]]:
    """Survivors by signature; the first in each group is nearest the seed."""
    groups: dict[str, list[Result]] = {}
    for r in hunt.survivors:
        groups.setdefault(r.observed["patched"].signature, []).append(r)
    return groups


def summary(hunt: Hunt) -> dict:
    count = hunt.count()
    return {
        "case": hunt.case.id,
        "disclosure": hunt.case.disclosure,
        "builds": hunt.case.builds,
        "variants": len(hunt.results),
        "verdicts": {v: count[v] for v in VERDICTS},
        "axes": {a.slot: {"claim": a.claim, "tried": list(a.values)} for a in hunt.case.axes},
        "leads": {sig: len(rs) for sig, rs in leads(hunt).items()},
        "exit_code": hunt.exit_code,
    }


def render(hunt: Hunt) -> str:
    count = hunt.count()
    lines = [f"apatea bugs · {hunt.case.id} · patched={hunt.case.builds['patched']}",
             f"  {len(hunt.results)} variants → "
             + ", ".join(f"{v}×{count[v]}" for v in VERDICTS)]
    for sig, rs in leads(hunt).items():
        lines.append(f"  !! {sig} survives the patch in {len(rs)} variant(s)")
        lines.append(f"       nearest the seed: {rs[0].variant.id}")
        if "reference" in rs[0].observed:
            still = sum(r.observed["reference"].violated for r in rs)
            lines.append(f"       on {hunt.case.builds['reference']}: {still} of {len(rs)} still break")
    lines.append("  perimeter: " + ", ".join(
        f"{a.slot}×{len(a.values)}" for a in hunt.case.axes))
    if hunt.exit_code == 2:
        lines.append("  NOT CLEAN: some variants were inconclusive")
    return "\n".join(lines)


def write(hunt: Hunt, out: Path) -> None:
    """Side effects: appends out/ledger.jsonl and writes out/survivors/*.txt."""
    if inside_checkout(out):
        raise CaseError("results may not be written inside this public repository")
    survivors = out / "survivors"
    survivors.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with (out / "ledger.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"kind": "hunt", "ts": stamp, **summary(hunt)}) + "\n")
        for r in hunt.results:
            digest = content_hash(r.variant.content)
            fh.write(json.dumps({
                "kind": "variant", "ts": stamp, "case": hunt.case.id,
                "variant": dict(r.variant.choice), "verdict": r.verdict,
                "observed": {k: [o.status, o.signature] for k, o in r.observed.items()},
                "content_hash": digest,
            }) + "\n")
            if r.verdict == "survives":
                name = digest.removeprefix("blake2s:") + ".txt"
                (survivors / name).write_text(r.variant.content, encoding="utf-8")
