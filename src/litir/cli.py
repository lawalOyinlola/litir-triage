"""The command line: `litir analyze <file or folder>` (task 11, D-146).

- A file gives its verdict as JSON.
- A folder gives one line per `.eml` file under it (or, with --json, one JSON verdict per line),
  then a summary. When the folder has a `tiers.yml`, or --tiers names one, the summary gives the
  detection rate on the phishing tier and the false-positive rate on the clean tier.
- Nothing leaves the machine unless --live is given. Then DNS (SPF, DKIM, DMARC, ARC) and RDAP
  are asked, and URLhaus and VirusTotal for each key set in the environment or in `.env`.
- --receiver names a YAML file with the receiving organisation's trusted hosts and networks; see
  `receiver.example.yml`.
"""

import argparse
import hashlib
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yara_x
from pydantic import BaseModel, ConfigDict, ValidationError
from yaml import YAMLError

from litir.analyze import Engine, analyze, load_receiver
from litir.auth import LiveResolver
from litir.intel import default_cache_path, from_env
from litir.parse import MAX_BYTES
from litir.rdap import LiveRdap
from litir.safeyaml import read_yaml
from litir.verdict import Verdict

_KEYS = ("VIRUSTOTAL_API_KEY", "ABUSECH_AUTH_KEY")


def shown(text: str) -> str:
    """A file name as it can be printed: control characters written out, so a name cannot send
    escape sequences to the terminal."""
    return "".join(c if c.isprintable() else f"<U+{ord(c):04X}>" for c in text)


def read_email(path: Path) -> tuple[bytes, str]:
    """At most one byte past the parse limit, which the parser then refuses, and the SHA-256 of
    the whole file, read in blocks: a verdict's `message_id` names the file, not its first bytes."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        kept = handle.read(MAX_BYTES + 1)
        digest.update(kept)
        while block := handle.read(1 << 20):
            digest.update(block)
    return kept, digest.hexdigest()


def load_env_keys(path: Path = Path(".env")) -> None:
    """The two intel keys from `.env`, when the environment does not set them already."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        name, _, value = line.partition("=")
        name, value = name.strip(), value.strip().strip("'\"")
        if name in _KEYS and value and not os.environ.get(name):
            os.environ[name] = value


class Tiers(BaseModel):
    """`tiers.yml`: what the emails in each folder should be, relative to the file's folder."""

    model_config = ConfigDict(extra="forbid", strict=True)

    phishing: list[str] = []
    clean: list[str] = []


@dataclass
class Tally:
    total: int = 0
    flagged: int = 0  # suspicious or phishing
    phishing: int = 0

    def add(self, verdict: Verdict) -> None:
        self.total += 1
        self.flagged += verdict.label != "clean"
        self.phishing += verdict.label == "phishing"

    def line(self, name: str, rate: str) -> str:
        if not self.total:
            return f"{name}: no emails"
        percent = 100 * self.flagged / self.total
        return (
            f"{name}: {self.total} emails, {self.flagged} flagged ({rate} {percent:.1f}%): "
            f"{self.phishing} phishing, {self.flagged - self.phishing} suspicious"
        )


@dataclass
class Summary:
    tiers: dict[str, list[Path]]
    tallies: dict[str, Tally] = field(default_factory=dict)
    unreadable: int = 0

    def tier_of(self, path: Path) -> str | None:
        resolved = path.resolve()
        for name, folders in self.tiers.items():
            if any(resolved.is_relative_to(folder) for folder in folders):
                return name
        return None

    def add(self, path: Path, verdict: Verdict) -> None:
        self.tallies.setdefault(self.tier_of(path) or "other", Tally()).add(verdict)

    def lines(self) -> list[str]:
        everything = sum(t.total for t in self.tallies.values())
        out = [f"Emails analysed: {everything}"]
        if self.unreadable:
            out.append(f"Could not be read: {self.unreadable}")
        if self.tiers:
            out.append(self.tallies.get("phishing", Tally()).line("Phishing tier", "detection rate"))
            out.append(self.tallies.get("clean", Tally()).line("Clean tier", "false-positive rate"))
            out.append(self.tallies.get("other", Tally()).line("Not in a tier", "flagged"))
        else:
            out.append(self.tallies.get("other", Tally()).line("All", "flagged"))
        return out


def load_tiers(path: Path | None) -> dict[str, list[Path]]:
    if path is None:
        return {}
    tiers = Tiers.model_validate(read_yaml(path))
    base = path.parent.resolve()
    return {
        "phishing": [(base / p).resolve() for p in tiers.phishing],
        "clean": [(base / p).resolve() for p in tiers.clean],
    }


def live_clients(live: bool) -> dict:
    if not live:
        return {}
    load_env_keys()
    return {
        "resolver": LiveResolver(),
        "rdap": LiveRdap(),
        "intel": from_env(default_cache_path()),
    }


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="litir", description="Phishing triage for raw emails.")
    commands = top.add_subparsers(dest="command", required=True)
    run = commands.add_parser("analyze", help="give the verdict on an .eml file or a folder of them")
    run.add_argument("path", type=Path, help="an .eml file, or a folder searched for .eml files")
    run.add_argument(
        "--live",
        action="store_true",
        help="ask DNS, RDAP, URLhaus and VirusTotal (each intel source only with its key); "
        "without it nothing leaves this machine",
    )
    run.add_argument("--receiver", type=Path, help="YAML file with trusted_hosts and trusted_networks")
    run.add_argument("--rules", type=Path, default=Path("rules"), help="the rules folder (default: rules)")
    run.add_argument("--tiers", type=Path, help="tiers file for a folder (default: tiers.yml in it)")
    run.add_argument("--json", action="store_true", help="for a folder: one JSON verdict per line")
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        engine = Engine.from_folder(
            args.rules, receiver=load_receiver(args.receiver), **live_clients(args.live)
        )
        tiers_file = args.tiers
        if tiers_file is None and (args.path / "tiers.yml").is_file():
            tiers_file = args.path / "tiers.yml"
        tiers = load_tiers(tiers_file) if args.path.is_dir() else {}
    # ValidationError is a ValueError; a YARA rule that does not compile is a CompileError.
    except (OSError, ValueError, YAMLError, yara_x.CompileError) as error:
        detail = error.errors()[0]["msg"] if isinstance(error, ValidationError) else error
        detail = "\n".join(shown(line) for line in str(detail).splitlines())  # names a file
        print(f"litir: cannot load the configuration: {detail}", file=sys.stderr)
        return 2

    if args.path.is_file():
        try:
            raw, digest = read_email(args.path)
        except OSError:
            print(f"litir: cannot read {shown(str(args.path))}", file=sys.stderr)
            return 2
        print(analyze(raw, engine, digest).model_dump_json(indent=2))
        return 0
    if not args.path.is_dir():
        print(f"litir: no such file or folder: {shown(str(args.path))}", file=sys.stderr)
        return 2

    summary = Summary(tiers)
    report = sys.stderr if args.json else sys.stdout
    for path in sorted(args.path.rglob("*.eml")):
        try:
            raw, digest = read_email(path)
        except OSError:
            summary.unreadable += 1
            print(f"cannot read {shown(str(path))}", file=sys.stderr)
            continue
        verdict = analyze(raw, engine, digest)
        summary.add(path, verdict)
        if args.json:
            print(verdict.model_dump_json())
        else:
            print(f"{verdict.label:<10} {verdict.score:>3}  {shown(str(path.relative_to(args.path)))}")
    print("\n".join(summary.lines()), file=report)
    return 0
