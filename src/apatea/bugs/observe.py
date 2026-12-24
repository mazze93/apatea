"""Run one input against one build and name what happened.

The oracle is a memory-safety report or a fatal signal. A non-zero exit alone is
not a violation: rejecting bad input with an error is what a fixed program does.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPORT = re.compile(r"ERROR: (?:Address|Memory|Thread)Sanitizer: (?:attempting )?(\S+)")
FRAME = re.compile(r"^\s*#\d+ 0x[0-9a-f]+ in (\S+) (\S+)", re.M)
RUNTIME = re.compile(r"^\S+:\d+:\d+: runtime error: (.+)$", re.M)
# Frames in the sanitizer or libc say how the crash was noticed, not where it is.
FOREIGN = re.compile(r"sanitizer|sysdeps|/lib/|/lib64/|^\(")


@dataclass(frozen=True)
class Observation:
    status: str            # "ok" | "violation" | "rejected" | "inconclusive"
    signature: str = ""    # e.g. "heap-use-after-free@searchWith"

    @property
    def violated(self) -> bool:
        return self.status == "violation"


def signature(returncode: int, stderr: str) -> str:
    """'' when the process showed no memory-safety violation."""
    report = REPORT.search(stderr)
    if report and report[1] == "stack-overflow":
        # The top frame is wherever the stack ran out, which moves between runs.
        return "stack-overflow@recursion"
    if report:
        stack = re.split(r"\n\s*\n", stderr[report.end():], maxsplit=1)[0]
        own = [fn for fn, where in FRAME.findall(stack) if not FOREIGN.search(where)]
        return f"{report[1]}@{own[0] if own else 'unknown'}"
    runtime = RUNTIME.search(stderr)
    if runtime:
        return "undefined-behavior@" + re.sub(r"0x[0-9a-f]+|\d+", "N", runtime[1])
    if returncode < 0:
        try:
            return "signal@" + signal.Signals(-returncode).name
        except ValueError:
            return f"signal@{-returncode}"
    return ""


def observe(argv: tuple[str, ...], build: Path, content: str, timeout_s: float,
            rejected: re.Pattern[str] | None = None) -> Observation:
    """Side effects: runs the build in a throwaway directory with a bare environment."""
    command = [a.replace("{build}", str(build.resolve())) for a in argv]
    env = {"PATH": os.defpath, "LC_ALL": "C",
           "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=0",
           "UBSAN_OPTIONS": "print_stacktrace=0"}
    with tempfile.TemporaryDirectory(prefix="apatea-") as cwd:
        try:
            done = subprocess.run(command, input=content.encode(), capture_output=True,
                                  cwd=cwd, env=env, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            return Observation("inconclusive", "timeout")
    # A build that cannot start raises OSError: the run is broken, not the variant.
    stderr = done.stderr.decode(errors="replace")
    found = signature(done.returncode, stderr)
    if found:
        return Observation("violation", found)
    if rejected and rejected.search(stderr):
        return Observation("rejected")
    return Observation("ok")
