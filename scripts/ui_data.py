"""Write what the triage UI shows: the verdicts and each email's disarmed body.

    uv run python scripts/ui_data.py [--out FILE] [--bodies FOLDER]

`ui/data/verdicts.json` holds every verdict (task 15, D-152). `ui/public/bodies/<message_id>.json`
holds one email's body, cleaned by `litir.view` (task 16, D-153); the page fetches only the one it
shows, so the 54 bodies are not all sent with every page.

The UI and the read-only demo (task 18) show only committed emails: the six public sublime-rules
emails, the 30 synthetic benign emails and the 18 synthetic test emails. The Phishing Pot sample
is fetched by manifest and is not committed, so it is left out.

The engine runs offline (no DNS, RDAP or intel lookups), with the example receiver the benign set
was written for. `analysed_at` is fixed, so the output is the same bytes on every run: a test
rebuilds the files and compares them with the committed ones, so a hand edit or a drift fails.
Change ANALYSED_AT when the engine or the rules change and the files are rebuilt on purpose.
"""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from litir.analyze import Engine, analyze, load_receiver
from litir.cli import read_email
from litir.parse import parse
from litir.view import body_of

ROOT = Path(__file__).resolve().parent.parent
FOLDERS = ("corpus/public/sublime", "corpus/benign", "corpus/synthetic")
ANALYSED_AT = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)


def build() -> tuple[list[dict], dict[str, dict]]:
    """Every verdict, and each email's body by message ID."""
    engine = Engine.from_folder(
        ROOT / "rules",
        receiver=load_receiver(ROOT / "receiver.example.yml"),
        now=lambda: ANALYSED_AT,
    )
    found, bodies = [], {}
    for folder in FOLDERS:
        for path in sorted((ROOT / folder).glob("*.eml")):
            raw, digest = read_email(path)
            verdict = analyze(raw, engine, digest)
            found.append(verdict.model_dump(mode="json"))
            bodies[verdict.message_id] = body_of(parse(raw)).model_dump(mode="json")
    return sorted(found, key=lambda v: v["message_id"]), bodies  # a stable order; the UI sorts


def write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    args.add_argument("--out", type=Path, default=ROOT / "ui" / "data" / "verdicts.json")
    args.add_argument("--bodies", type=Path, default=ROOT / "ui" / "public" / "bodies")
    options = args.parse_args()
    verdicts, bodies = build()
    options.out.parent.mkdir(parents=True, exist_ok=True)
    write_json(options.out, verdicts)
    options.bodies.mkdir(parents=True, exist_ok=True)
    for old in options.bodies.glob("*.json"):  # an email no longer in the corpus leaves no body
        if old.stem not in bodies:
            old.unlink()
    for message_id, body in bodies.items():
        write_json(options.bodies / f"{message_id}.json", body)


if __name__ == "__main__":
    main()
