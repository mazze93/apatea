"""Known bug in, variants out, a recorded verdict for each.

The text runner asks whether a gate still sees a meaning-preserving disguise.
This package asks the sibling question about a patch: does the fix still hold
when the defect is reached another way?

    case      load and validate one bug, described as data (TOML)
    expand    template x axes -> every variant, none dropped silently
    observe   run one input against one build; turn the result into a signature
    hunt      controls first, then a verdict per variant
    ledger    findings plus perimeter, as text and as append-only JSONL
    cli       python3 -m apatea.bugs.cli CASE --builds DIR
"""
