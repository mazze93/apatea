"""Take one known bug through to a verdict for every variant.

    python3 -m apatea.bugs.cli cases/sqlite-with-stack/case.toml --builds ~/builds --out ~/hunts/x

Exit codes: 0 the fix held for every variant, 1 at least one survived it,
2 could not run or did not finish.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .case import CaseError, inside_checkout, load
from .hunt import hunt
from .ledger import render, write


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="apatea-bugs", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("case", type=Path)
    p.add_argument("--builds", type=Path, required=True, help="directory holding the case's builds")
    p.add_argument("--out", type=Path, help="write the ledger and survivors here")
    p.add_argument("--workers", type=int, default=4)
    a = p.parse_args(argv)
    try:
        if a.out and inside_checkout(a.out):
            raise CaseError("results may not be written inside this public repository")
        result = hunt(load(a.case), a.builds, max(1, a.workers))
        if a.out:
            write(result, a.out)
    except (CaseError, OSError) as exc:
        print(f"apatea-bugs: {exc}", file=sys.stderr)
        return 2
    print(render(result))
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
