"""Tests for sealed reasoning handling in the rater harness and the CI check.

Version: 1.0.0
Owner: Rock Lambros

Every sealed value here is random bytes made at test time. No provider block
is used, so nothing in this file can be replayed.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_sealed_reasoning as checker  # noqa: E402
import execute_raters_v12 as runner  # noqa: E402
from sealed_reasoning import PLACEHOLDER, drop_sealed, find_sealed  # noqa: E402


def fake_blob(n: int = 600) -> str:
    return base64.b64encode(os.urandom(n)).decode()


def fake_body(provider: str) -> dict:
    return {
        "id": "gen-test",
        "provider": provider,
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "{}",
                "reasoning_details": [
                    {"type": "reasoning.text", "text": "plain thoughts", "signature": fake_blob(), "index": 0},
                    {"type": "reasoning.encrypted", "data": fake_blob(), "id": "rs_1", "index": 1},
                    {"type": "reasoning.summary", "summary": "short summary", "index": 2},
                ],
            },
        }],
        "content": [
            {"type": "thinking", "thinking": "visible", "signature": fake_blob()},
            {"type": "redacted_thinking", "data": fake_blob()},
        ],
        "output": [{"type": "reasoning", "encrypted_content": fake_blob(), "summary": []}],
        "candidates": [{"content": {"parts": [{"text": "x", "thoughtSignature": fake_blob()}]}}],
        "usage": {"cost": 0.0, "completion_tokens": 10, "completion_tokens_details": {"reasoning_tokens": 5}},
    }


def test_drop_removes_every_sealed_field_and_keeps_plaintext():
    body = fake_body("Azure")
    assert len(find_sealed(body)) == 6
    assert drop_sealed(body) == 6
    assert find_sealed(body) == []
    rd = body["choices"][0]["message"]["reasoning_details"]
    assert [e["type"] for e in rd] == ["reasoning.text", "reasoning.encrypted", "reasoning.summary"]
    assert rd[0]["text"] == "plain thoughts" and rd[2]["summary"] == "short summary"
    assert body["content"][0]["thinking"] == "visible"


def test_placeholder_and_empty_count_as_clean():
    body = {"reasoning_details": [{"type": "reasoning.encrypted", "data": PLACEHOLDER},
                                  {"type": "reasoning.text", "text": "t", "signature": ""}]}
    assert find_sealed(body) == []


def test_unknown_long_base64_under_reasoning_key_is_caught():
    assert find_sealed({"reasoning_blob": {"opaque": fake_blob()}}) != []
    assert find_sealed({"outputs": {"data": {"image/png": fake_blob()}}}) == []


def _cell() -> dict:
    packet = sorted((ROOT / "packets_v11" / "base").glob("*.json"))
    packet = next(p for p in packet if p.name != "bridge_manifest.json")
    pk = json.loads(packet.read_text())
    return {"cell_id": f"base/A/{pk['finding_id']}", "arm": "base", "slot": "A",
            "finding_id": pk["finding_id"], "packet_path": str(packet.relative_to(ROOT)),
            "prompt_sha256": pk["prompt_sha256"]}


@pytest.mark.parametrize("keep", [False, True])
def test_harness_writes_raw_without_sealed_blocks_by_default(tmp_path, monkeypatch, keep):
    monkeypatch.setattr(runner, "call_once", lambda *a, **k: (fake_body("Azure"), {"http_status": 200, "elapsed_s": 0.1}))
    monkeypatch.setattr(runner, "spent_all", lambda run_dir: 0.0)
    monkeypatch.setitem(runner._settings, "drop_sealed_reasoning", not keep)
    # The runner stores raw paths relative to ROOT, so ROOT moves to a scratch tree
    # holding a copy of the packet. Nothing is written inside the repository.
    cell = _cell()
    (tmp_path / cell["packet_path"]).parent.mkdir(parents=True)
    (tmp_path / cell["packet_path"]).write_bytes((ROOT / cell["packet_path"]).read_bytes())
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    run_dir = tmp_path / "runs" / "test-run"
    res = runner.run_cell("unused-key", cell, run_dir)
    assert res["status"] == "complete"
    raw = json.loads(next(run_dir.joinpath("raw").rglob("*.json")).read_text())
    if keep:
        assert len(find_sealed(raw["body"])) == 6
        assert "sealed_reasoning_dropped" not in raw["meta"]
    else:
        assert find_sealed(raw["body"]) == []
        assert raw["meta"]["sealed_reasoning_dropped"] == 6
        assert raw["body"]["choices"][0]["message"]["reasoning_details"][0]["text"] == "plain thoughts"


def test_default_setting_is_drop():
    import importlib
    fresh = importlib.reload(runner)
    assert fresh._settings["drop_sealed_reasoning"] is True


def _git_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    return tmp_path


def test_checker_passes_redacted_and_fails_unredacted(tmp_path):
    clean = {"choices": [{"message": {"reasoning_details": [{"type": "reasoning.encrypted", "data": PLACEHOLDER}]}}]}
    dirty = fake_body("Azure")
    repo = _git_repo(tmp_path / "clean", {"a.json": json.dumps(clean, indent=2)})
    assert checker.check(repo) == ([], [])
    repo = _git_repo(tmp_path / "dirty", {"a.json": json.dumps(dirty, indent=2),
                                          "b.log": 'resp {"type": "reasoning", "encrypted_content": "' + fake_blob() + '"}\n',
                                          "c.jsonl": json.dumps(dirty) + "\n"})
    findings, errors = checker.check(repo)
    assert errors == []
    assert sum(f.startswith("a.json") for f in findings) == 6
    assert sum(f.startswith("c.jsonl") for f in findings) == 6
    assert any(f.startswith("b.log") for f in findings)
    assert all(len(f) < 200 for f in findings)  # paths and lengths only, never values


def test_committed_archive_is_clean():
    findings, errors = checker.check(ROOT)
    assert findings == [] and errors == []
