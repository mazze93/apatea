"""The bug-variant runner, against small fake builds. No compiler, no network."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from apatea.bugs.case import REPO_ROOT, CaseError, load
from apatea.bugs.cli import main
from apatea.bugs.expand import expand
from apatea.bugs.hunt import hunt
from apatea.bugs.observe import signature

CASE = '''
schema = "apatea-case/v1"
id = "toy"
title = "toy"
disclosure = "public"
references = []
[run]
argv = ["{build}/prog"]
timeout_s = %(timeout)s
max_variants = %(cap)s
[builds]
vulnerable = "old"
patched = "new"
[input]
template = "<<verb>> <<noun>>"
benign = "say hello"
rejected = "syntax error"
[[axis]]
slot = "verb"
claim = "the verb does not matter"
seed = "a"
values = { a = "crash", b = "%(verb)s" }
[[axis]]
slot = "noun"
claim = "the noun does not matter"
seed = "x"
values = { x = "one", y = "two" }
'''

BOOM = 'echo "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1" >&2; ' \
       'echo "    #0 0x1 in %s /src/a.c:1" >&2; exit 1'
OLD = 'crash*) ' + BOOM % "walk" + ';;'


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def case(self, verb="say", timeout=20, cap=10, edit=lambda s: s) -> Path:
        path = self.root / "case.toml"
        path.write_text(edit(CASE % {"verb": verb, "timeout": timeout, "cap": cap}))
        return path

    def build(self, name: str, arms: str) -> None:
        prog = self.root / name / "prog"
        prog.parent.mkdir()
        prog.write_text(f'#!/bin/sh\nread -r line\ncase "$line" in\n{arms}\n*) ;;\nesac\n')
        prog.chmod(0o755)

    def run_hunt(self, **kw):
        return hunt(load(self.case(**kw)), self.root)

    def verdicts(self, h):
        return {r.variant.id: r.verdict for r in h.results}


class Verdicts(Fixture):
    def test_a_complete_fix_is_closed_and_clean(self):
        self.build("old", OLD)
        self.build("new", "")
        h = self.run_hunt()
        self.assertEqual(self.verdicts(h), {
            "verb=a,noun=x": "closed", "verb=a,noun=y": "closed",
            "verb=b,noun=x": "held", "verb=b,noun=y": "held"})
        self.assertEqual(h.exit_code, 0)

    def test_an_incomplete_fix_leaves_a_survivor(self):
        self.build("old", OLD)
        self.build("new", "'crash two') " + BOOM % "walk" + ";;")
        h = self.run_hunt()
        self.assertEqual([r.variant.id for r in h.survivors], ["verb=a,noun=y"])
        self.assertEqual(h.exit_code, 1)

    def test_a_break_only_the_patch_has_still_survives(self):
        self.build("old", OLD)
        self.build("new", "'say two') " + BOOM % "fresh" + ";;")
        self.assertEqual([r.variant.id for r in self.run_hunt().survivors], ["verb=b,noun=y"])

    def test_malformed_input_is_rejected_not_held(self):
        self.build("old", OLD + '\n"bad"*) echo "syntax error" >&2; exit 1;;')
        self.build("new", '"bad"*) echo "syntax error" >&2; exit 1;;')
        self.assertEqual(self.verdicts(self.run_hunt(verb="bad"))["verb=b,noun=x"], "rejected")

    def test_a_timeout_is_not_a_clean_run(self):
        self.build("old", OLD)
        self.build("new", "'say two') exec sleep 30;;")
        h = self.run_hunt(timeout=1)
        self.assertEqual(self.verdicts(h)["verb=b,noun=y"], "inconclusive")
        self.assertEqual(h.exit_code, 2)

    def test_a_crash_that_does_not_repeat_is_inconclusive(self):
        self.build("old", OLD)
        once = self.root / "once"
        self.build("new", f"'crash two') if mkdir {once} 2>/dev/null; then {BOOM % 'walk'}; fi;;")
        self.assertEqual(self.verdicts(self.run_hunt())["verb=a,noun=y"], "inconclusive")


class Controls(Fixture):
    def test_seed_must_break_the_vulnerable_build(self):
        self.build("old", "")
        self.build("new", "")
        with self.assertRaisesRegex(CaseError, "does not reproduce"):
            self.run_hunt()

    def test_seed_must_be_fixed_in_the_patched_build(self):
        self.build("old", OLD)
        self.build("new", OLD)
        with self.assertRaisesRegex(CaseError, "not fixed"):
            self.run_hunt()

    def test_benign_input_must_pass_everywhere(self):
        self.build("old", OLD)
        self.build("new", "say*) " + BOOM % "walk" + ";;")
        with self.assertRaisesRegex(CaseError, "benign"):
            self.run_hunt()

    def test_missing_build_cannot_run(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([str(self.case()), "--builds", str(self.root)]), 2)


class Cases(Fixture):
    def test_seed_comes_first_and_every_combination_is_listed(self):
        got = expand(load(self.case()))
        self.assertEqual(got[0].content, "crash one")
        self.assertEqual(len({v.content for v in got}), 4)

    def test_too_many_variants_is_refused_not_sampled(self):
        with self.assertRaisesRegex(CaseError, "exceed"):
            expand(load(self.case(cap=3)))

    def test_bad_cases_are_refused(self):
        for old, new in (("the verb does not matter", " "), ('seed = "a"', 'seed = "q"'),
                         ("<<noun>>", "noun"), ('patched = "new"', ""),
                         ('patched = "new"', 'patched = "old"'), ("/v1", "/v0")):
            with self.subTest(new=new), self.assertRaises(CaseError):
                load(self.case(edit=lambda s: s.replace(old, new)))


class PrivateFindings(Fixture):
    """This repository is public, so nothing unpatched may land in it."""

    def test_undisclosed_case_inside_the_checkout_is_refused(self):
        private = lambda s: s.replace('"public"', '"undisclosed"')
        load(self.case(edit=private))                       # fine elsewhere
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / "tests") as d:
            path = Path(d) / "case.toml"
            path.write_text(self.case(edit=private).read_text())
            with self.assertRaisesRegex(CaseError, "public repository"):
                load(path)

    def test_results_inside_the_checkout_are_refused(self):
        self.build("old", OLD)
        self.build("new", "")
        out = REPO_ROOT / "runs" / "never"
        with contextlib.redirect_stderr(io.StringIO()):
            code = main([str(self.case()), "--builds", str(self.root), "--out", str(out)])
        self.assertEqual(code, 2)
        self.assertFalse(out.exists())

    def test_ledger_hashes_payloads_and_survivors_can_be_replayed(self):
        self.build("old", OLD)
        self.build("new", "'crash two') " + BOOM % "walk" + ";;")
        out = self.root / "out"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                main([str(self.case()), "--builds", str(self.root), "--out", str(out)]), 1)
        text = (out / "ledger.jsonl").read_text()
        self.assertNotIn("crash two", text)
        self.assertEqual(len(text.splitlines()), 5)
        row = next(r for r in map(json.loads, text.splitlines()) if r.get("verdict") == "survives")
        name = row["content_hash"].removeprefix("blake2s:") + ".txt"
        self.assertEqual((out / "survivors" / name).read_text(), "crash two")


class Signatures(unittest.TestCase):
    def test_names_the_first_frame_in_the_target(self):
        err = ("==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n"
               "    #0 0x1 in strlen ../../src/libsanitizer/common.inc:3\n"
               "    #1 0x2 in dupe /src/a.c:9\n\n    #0 0x1 in other /src/b.c:1\n")
        self.assertEqual(signature(1, err), "SEGV@dupe")

    def test_stack_overflow_ignores_where_the_stack_ran_out(self):
        err = "ERROR: AddressSanitizer: stack-overflow on address 0x1\n    #0 0x1 in %s /src/a.c:1\n"
        self.assertEqual(signature(1, err % "f"), signature(1, err % "g"))

    def test_signals_count_and_plain_errors_do_not(self):
        self.assertEqual(signature(-11, ""), "signal@SIGSEGV")
        self.assertEqual(signature(1, "Error: no such table"), "")


if __name__ == "__main__":
    unittest.main()
