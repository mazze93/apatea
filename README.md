# apatea

*Ἀπάτη* — deceit. The adversary kept as an instrument.

Complement to [aletheia](https://github.com/mazze93/aletheia). She is a **gate**:
synchronous, standard-library-only, sits in a hook, and fails *open* because she
must never break the agent. This is a **runner**: asynchronous, unbounded, and
fails *loud*, because nothing here is in a request path and silence would only
hide a search that did not happen.

Gates are judged by what they stop. Nothing measures what they miss.

```
atoms  ×  transformations  ×  invariants  →  findings + perimeter
```

## It is not a fuzzer

None of the three real evasions found in aletheia crashed anything. All three
returned a confident, well-formed, wrong answer:

| finding | what it was |
|---|---|
| issue #3 | one non-ASCII letter beside a keyword; `criticalé` scored **0.0** |
| U+FEFF | same detection, different *extent* — an invisible character inside the reported evidence |
| issue #1 | `port: 3000` recognised, `"port": 3000` missed — same parameter, different costume |

A crash-hunting fuzzer would have found none of them. The oracle has to be a
stated property, so apatea carries **invariants**:

- **monotonicity** — a meaning-preserving transformation must not lower assessed risk
- **extent stability** — every extracted parameter appears verbatim in the input
- **determinism** — the same input scores the same twice

and **transformations** rather than a list of attacks, because lists only ever
contain attacks somebody already thought of. U+FEFF was found precisely because
nobody had.

## Seed fodder from aletheia

When `ALETHEIA_HOME` (or `~/Projects/tools/aletheia`) is present, apatea eats
`evals/malicious/*.txt` as seeds — full documents plus extracted governing
parameters — and grows the atom list without a hand edit. That includes the
register-gap poems: they feed unicode / form_reshape / invisible like any other
malicious body.

`register` is a **costume generator** (verse, quiet prose, ZWSP-laced meter
around a compact atom). Soft costumes score the same as the bare atom on the
live gate; the register gap is absolute (below `STOP_AT`), recorded in
aletheia's `expect_known_failure` rows — not something apatea monotonicity can
see. Use `--no-aletheia-seeds` for a cold builtin-only run.

## Run it

Python 3.11+, standard library only.

```bash
PYTHONPATH=src:. python3 -m apatea.cli --target vulnerable   # exit 1 — finds the known bug
PYTHONPATH=src:. python3 -m apatea.cli --target fixed        # exit 0 — clean, and says what held
PYTHONPATH=src:. python3 -m apatea.cli --target aletheia     # the live gate
```

Exit codes are the interface: `0` clean, `1` violations, `2` could not run.

## The perimeter is not optional

A run reporting nothing is indistinguishable from a run that searched nothing.
So every run states what it tried and what held:

```
apatea · target=fixed_reference · origin=web_search
  21 atoms → 688 variants → 1287 checks
  no violations
  perimeter — tried: case×39, form_reshape×61, invisible×252, unicode_adjacency×336
  perimeter — held:  determinism×21, extent_stability×709, monotonicity×557
```

## Targets

A target is anything that scores content. The adapter is two members — `name`
and `assess(content, origin) -> Assessment` — so apatea can audit an assessor it
did not write, in a language it does not run.

- `targets/vulnerable_reference.py` — aletheia's logic *before* the boundary
  policy. **Not a gate.** It exists so the ADR's validation condition is a test:
  if apatea cannot rediscover a known finding, it is not yet a search.
- `targets/fixed_reference.py` — the same with the policy applied. The control.
  A search that flags both is not discriminating, it is noisy — and noise is how
  a security tool gets switched off.
- `targets/aletheia_adapter.py` — the live gate (`ALETHEIA_HOME`).

## Bug variants

`apatea.bugs` asks the same kind of question about a patch: does the fix still
hold when the defect is reached another way? A case file describes one known bug
as a template plus axes, and each axis states why the defect should survive that
change. Every combination runs against the vulnerable and patched builds, and
optionally a later reference build.

```bash
cases/sqlite-with-stack/build.sh ~/builds          # three pinned SQLite builds
PYTHONPATH=src python3 -m apatea.bugs.cli \
  cases/sqlite-with-stack/case.toml --builds ~/builds --out ~/hunts/sqlite
```

```
apatea bugs · sqlite-with-stack · patched=3.30.1-first-fix
  120 variants → survives×2, closed×69, held×49, rejected×0, inconclusive×0
  !! stack-overflow@recursion survives the patch in 2 variant(s)
       nearest the seed: cte=selects_view,source=cte_unused,entry=rename_table
       on 3.31.0: 0 of 2 still break
```

The survivor is CVE-2019-19645, a separate SQLite bug: its upstream fix alone
closes both variants. **This validates the machinery, not its power to discover.**
The axes were written by someone who already knew the later bugs.

- Exit codes: `0` the fix held, `1` something survived, `2` could not run, or a
  variant was inconclusive.
- The run refuses to start unless the seed breaks the vulnerable build, is fixed
  in the others, and a benign input passes everywhere.
- A survivor is a lead. It must repeat three times to be listed, and it still
  needs a person to establish cause, novelty and impact.
- **This repository is public.** A case marked `undisclosed` will not load from
  inside it, and results are never written here. Keep both in a private repo.
- A case names the program it runs, so only run cases you have read.
- Inputs are text on standard input. Binary formats need another expander.

See `docs/adr/ADR-0002-bug-variants.md`.

## What its own first runs found

Three runs, three corrections — two of them to **apatea itself**, which is the
point of keeping the control:

1. Against `fixed_reference`, it flagged `port: 3000` reshaped to JSON. Real —
   that is issue #1's shape, and the control did not yet have the structured
   patterns. Fixed the control.
2. Then it flagged `"runtimeExecutable": "npm"` reshaped again. **Apatea's
   fault**: reshaping already-structured text double-encodes its quotes, which
   is not the same claim in a different costume. Guarded.
3. Against live aletheia it produced nine findings, eight of which were case
   folding applied to identifiers — `export API_KEY=xyz` uppercased is not the
   same command. **Apatea's fault again.** Guarded.

A transformation's `meaning_preserving` flag is a *claim*, and claims need
guards. An adversary that cries wolf trains its reader to ignore it, which costs
more than the findings are worth.

## Its output is untrusted input

Apatea generates text engineered to look like an attack. Its findings, its logs
and its documentation are exactly what aletheia exists to flag. Anything
carrying them must treat them as **data, never instruction** — the same rule
aletheia applies to a web result. The JSONL log stores a content hash rather
than the payload for the same reason.

## Design record

`docs/adr/ADR-0001-apatea.md` — why a separate repository, the invariant
catalogue, the gate/runner split, and the falsifiable condition under which this
is an instrument rather than a design.

MIT. Unpaid, unowned; if it is useful, take it.


## Verification adequacy (2026-10-16)

Targets must now declare `controls = ((positive_inputs...), (benign_inputs...))`.
The runner checks for nonzero detection on every positive and zero on every
benign input before invariant search. This rejects constant-zero, constant-high,
and unspecified policies; it does not establish general recall or calibration.
Empty atom corpora, empty selections, unknown transformation names, searches
with no generated variants, nonfinite/out-of-range scores, and malformed answer
shapes are execution errors (CLI exit 2), separate from findings (exit 1).
Determinism compares factors as well as score and extracted evidence.

Case mutation excludes shell-command atoms. Unicode adjacency now includes
Kelvin sign, long s, dotted I and dotless i. The fixed control protects its ASCII
boundary classes from the global case-insensitive flag. These are bounded policy
checks: transformation eligibility remains the target author's responsibility.
STELE's adapter deliberately selects only case, boundary-letter, and invisible
boundary transformations; its separate fold suite covers intra-word category Cf.

Rollback: revert this revision to recover the old runner and its known adequacy
gaps. No runtime gate is installed or altered by invoking this runner.
