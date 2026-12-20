"""Write the verdicts the triage UI shows: `ui/data/verdicts.json` (task 15, D-152).

    uv run python scripts/ui_data.py [--out FILE]

The UI and the read-only demo (task 18) show only committed emails: the six public sublime-rules
emails, the 30 synthetic benign emails and the 18 synthetic test emails. The Phishing Pot sample
is fetched by manifest and is not committed, so it is left out.

The engine runs offline (no DNS, RDAP or intel lookups), with the example receiver the benign set
was written for. `analysed_at` is fixed, so the output is the same bytes on every run: a test
rebuilds the file and compares it with the committed one, so a hand edit or a drift fails. Change
ANALYSED_AT when the engine or the rules change and the file is rebuilt on purpose.
"""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from litir.analyze import Engine, analyze, load_receiver
from litir.cli import read_email

ROOT = Path(__file__).resolve().parent.parent
FOLDERS = ("corpus/public/sublime", "corpus/benign", "corpus/synthetic")
ANALYSED_AT = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)


def verdicts() -> list[dict]:
    engine = Engine.from_folder(
        ROOT / "rules",
        receiver=load_receiver(ROOT / "receiver.example.yml"),
        now=lambda: ANALYSED_AT,
    )
    found = []
    for folder in FOLDERS:
        for path in sorted((ROOT / folder).glob("*.eml")):
            raw, digest = read_email(path)
            found.append(analyze(raw, engine, digest).model_dump(mode="json"))
    return sorted(found, key=lambda v: v["message_id"])  # a stable order; the UI sorts by date


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    args.add_argument("--out", type=Path, default=ROOT / "ui" / "data" / "verdicts.json")
    out = args.parse_args().out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(verdicts(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
