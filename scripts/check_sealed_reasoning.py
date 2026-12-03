#!/usr/bin/env python3
"""Fail when a tracked file carries an unredacted provider-sealed reasoning block.

Version: 1.0.0
Owner: Rock Lambros

Runs in CI on every push and pull request. Prints only file paths, JSON paths
and value lengths, never a value, so the CI log cannot leak a block.

JSON and notebooks are parsed and walked. JSONL is parsed line by line. Every
other text file is scanned line by line for a sealed field name next to a long
base64 value, which covers raw HTTP bodies pasted into logs. A JSON file that
does not parse fails the check, because an unparsed file cannot be cleared.

Usage: check_sealed_reasoning.py [repo_root]   (exit 0 clean, 1 found, 2 error)
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sealed_reasoning import find_sealed  # noqa: E402

TEXT_FIELD = re.compile(
    r"""["']?(encrypted_content|thought_signature|thoughtSignature|signature|data)["']?\s*[:=]\s*["']?([A-Za-z0-9+/_\-]{200,}={0,2})"""
)
TEXT_CONTEXT = re.compile(r"reasoning|redacted_thinking|thinking|thought|encrypted_content", re.I)
ALWAYS_SEALED = {"encrypted_content", "thought_signature", "thoughtSignature"}


def tracked(root: Path) -> list[Path]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
    return [root / p for p in out.decode().split("\0") if p]


def read_text(path: Path) -> str | None:
    data = path.read_bytes()
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def scan_text_lines(text: str) -> list[tuple[str, int]]:
    hits = []
    for n, line in enumerate(text.splitlines(), 1):
        for m in TEXT_FIELD.finditer(line):
            if m.group(1) in ALWAYS_SEALED or TEXT_CONTEXT.search(line):
                hits.append((f"line {n} field {m.group(1)}", len(m.group(2))))
    return hits


def check(root: Path) -> tuple[list[str], list[str]]:
    findings, errors = [], []
    for path in tracked(root):
        if not path.is_file():
            continue
        text = read_text(path)
        if text is None:
            continue
        rel = path.relative_to(root)
        hits: list[tuple[str, int]] = []
        if path.suffix in (".json", ".ipynb"):
            try:
                hits = find_sealed(json.loads(text))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel}: JSON does not parse at line {exc.lineno}")
                continue
        elif path.suffix == ".jsonl":
            for n, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    hits += [(f"line {n} {p}", ln) for p, ln in find_sealed(json.loads(line))]
                except json.JSONDecodeError:
                    hits += [(f"line {n} {p}", ln) for p, ln in scan_text_lines(line)]
        else:
            hits = scan_text_lines(text)
        findings += [f"{rel}: {p} (length {ln})" for p, ln in hits]
    return findings, errors


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    findings, errors = check(root)
    for e in errors:
        print("ERROR", e)
    for f in findings:
        print("SEALED", f)
    if findings:
        print(f"{len(findings)} unredacted sealed reasoning value(s). Redact them before committing.")
        return 1
    if errors:
        return 2
    print("No unredacted sealed reasoning blocks in tracked files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
