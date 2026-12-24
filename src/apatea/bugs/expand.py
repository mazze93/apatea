"""Template x axes: enumerated, so the perimeter can say exactly what was tried."""
from __future__ import annotations

from dataclasses import dataclass
from itertools import product
from math import prod

from .case import SLOT, Case, CaseError


@dataclass(frozen=True)
class Variant:
    choice: tuple[tuple[str, str], ...]   # (slot, value name), in axis order
    content: str
    distance: int                         # axes that differ from the seed

    @property
    def id(self) -> str:
        return ",".join(f"{slot}={name}" for slot, name in self.choice)


def expand(case: Case) -> list[Variant]:
    """Every combination, seed first, then nearest to the seed first."""
    size = prod(len(a.values) for a in case.axes)
    if size > case.max_variants:
        raise CaseError(f"{size} variants exceed max_variants={case.max_variants}; "
                        "narrow an axis rather than sampling silently")
    out = []
    for names in product(*(a.values for a in case.axes)):
        text = {a.slot: a.values[n] for a, n in zip(case.axes, names)}
        # One pass: a value containing <<slot>> is content, not a second template.
        content = SLOT.sub(lambda m: text[m[1]], case.template)
        distance = sum(n != a.seed for a, n in zip(case.axes, names))
        out.append(Variant(tuple(zip((a.slot for a in case.axes), names)), content, distance))
    return sorted(out, key=lambda v: v.distance)
