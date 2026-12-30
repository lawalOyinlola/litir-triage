"""The verdicts the UI shows are what the engine writes now (task 15, D-152)."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMMITTED = ROOT / "ui" / "data" / "verdicts.json"
BODIES = ROOT / "ui" / "public" / "bodies"
BANDS = ROOT / "ui" / "data" / "bands.json"


def test_the_committed_ui_data_is_what_the_script_writes(tmp_path):
    out, bands, bodies = tmp_path / "verdicts.json", tmp_path / "bands.json", tmp_path / "bodies"
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "ui_data.py"), "--out", str(out),
         "--bands", str(bands), "--bodies", str(bodies)],
        check=True, capture_output=True,
    )
    # A hand edit, or an engine or rule change without a rebuild, fails here.
    assert out.read_bytes() == COMMITTED.read_bytes()
    assert bands.read_bytes() == BANDS.read_bytes()
    rebuilt = {p.name: p.read_bytes() for p in sorted(bodies.glob("*.json"))}
    committed = {p.name: p.read_bytes() for p in sorted(BODIES.glob("*.json"))}
    assert len(rebuilt) == 54 and rebuilt == committed


def test_the_ui_data_holds_every_committed_email_once():
    verdicts = json.loads(COMMITTED.read_text(encoding="utf-8"))
    ids = [v["message_id"] for v in verdicts]
    assert len(ids) == len(set(ids)) == 54  # 6 sublime-rules, 30 benign, 18 synthetic


def test_the_bands_are_the_engines():
    assert json.loads(BANDS.read_text(encoding="utf-8")) == {"clean": 0, "suspicious": 30, "phishing": 70}


def test_the_demo_carries_the_sublime_rules_licence_with_their_bodies():
    # MIT: the copyright and permission notice goes with every copy (D-131). The export copies
    # ui/public/ as it is, so the notice reaches the demo beside the bodies.
    notice = (ROOT / "ui" / "public" / "licenses" / "sublime-rules.txt").read_text(encoding="utf-8")
    assert notice.endswith((ROOT / "corpus" / "public" / "sublime" / "LICENSE").read_text(encoding="utf-8"))
    manifest = (ROOT / "corpus" / "manifests" / "sublime.tsv").read_text(encoding="utf-8")
    for line in manifest.splitlines()[1:]:
        name, message_id = line.split("\t")
        assert f"{name}  /bodies/{message_id}.json" in notice
        assert (BODIES / f"{message_id}.json").exists()
