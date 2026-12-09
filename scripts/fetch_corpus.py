"""Download the public phishing corpus at pinned commits.

    uv run scripts/fetch_corpus.py sublime          # the 6 sublime-rules emails (committed, D-131)
    uv run scripts/fetch_corpus.py phishing-pot     # the 500-email Phishing Pot sample (D-130)

The files are saved as bytes and never opened, parsed or rendered here. Phishing Pot goes to
a gitignored folder; only its manifest (paths and SHA-256 hashes) is committed, so the same
sample can be rebuilt and checked on any machine.
"""

import hashlib
import json
import random
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SOURCES = {
    "sublime": {
        "repo": "sublime-security/sublime-rules",
        "commit": "84d2d7f0a590229d8586ec3460a11983b299a75a",
        "folder": "emls/",
        "dest": ROOT / "corpus/public/sublime",
        "manifest": ROOT / "corpus/manifests/sublime.tsv",
    },
    "phishing-pot": {
        "repo": "rf-peixoto/phishing_pot",
        "commit": "78be141545ed9e56eefb857808ac78e83eb81b81",
        "folder": "email/",
        "dest": ROOT / "corpus/external/phishing-pot",
        "manifest": ROOT / "corpus/manifests/phishing-pot.tsv",
        "sample": 500,
        "seed": 20261208,
    },
}

# A name from someone else's repository decides where a file lands on this disk.
# Only a plain file name is accepted: no folders, no "..", nothing hidden.
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.eml$")


def fetch(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"refusing a non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "litir-triage-corpus-fetch"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def list_emails(src: dict) -> list[str]:
    """Every .eml path in the folder, at the pinned commit (not the moving main branch)."""
    url = f"https://api.github.com/repos/{src['repo']}/git/trees/{src['commit']}?recursive=1"
    tree = json.loads(fetch(url))
    if tree.get("truncated"):
        raise RuntimeError("GitHub truncated the file list; the sample would not be reproducible")
    return sorted(
        item["path"] for item in tree["tree"]
        if item["type"] == "blob"
        and item["path"].startswith(src["folder"])
        and item["path"].endswith(".eml")
    )


def read_manifest(path: Path) -> dict[str, str]:
    rows = (line.split("\t") for line in path.read_text().splitlines() if line and not line.startswith("#"))
    return {name: digest for name, digest in rows}


def main(name: str) -> int:
    src = SOURCES[name]
    manifest = src["manifest"]

    if manifest.exists():
        # Rebuild: download exactly what the manifest lists, and check every hash.
        wanted = read_manifest(manifest)
        paths = [src["folder"] + n for n in wanted]
    else:
        # First run: choose the files. A fixed seed means the same choice every time.
        paths = list_emails(src)
        if "sample" in src:
            paths = sorted(random.Random(src["seed"]).sample(paths, src["sample"]))
        wanted = {}

    src["dest"].mkdir(parents=True, exist_ok=True)
    rows, bad = [], 0
    for path in paths:
        file_name = path.removeprefix(src["folder"])
        if not SAFE_NAME.match(file_name):
            print(f"  SKIPPED   {file_name!r}: not a plain .eml file name")
            bad += 1
            continue
        raw = fetch(f"https://raw.githubusercontent.com/{src['repo']}/{src['commit']}/{path}")
        digest = hashlib.sha256(raw).hexdigest()
        if wanted and wanted.get(file_name) != digest:
            print(f"  MISMATCH  {file_name}: hash differs from the manifest; not saved")
            bad += 1
            continue
        (src["dest"] / file_name).write_bytes(raw)
        rows.append(f"{file_name}\t{digest}")

    if not wanted:
        manifest.parent.mkdir(parents=True, exist_ok=True)
        header = f"# {src['repo']} at {src['commit']}"
        if "sample" in src:
            header += f", random sample of {src['sample']} with seed {src['seed']}"
        manifest.write_text("\n".join([header, *rows]) + "\n")

    print(f"{name}: {len(rows)} saved to {src['dest'].relative_to(ROOT)}, {bad} refused")
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in SOURCES:
        sys.exit(f"usage: fetch_corpus.py {{{'|'.join(SOURCES)}}}")
    sys.exit(main(sys.argv[1]))
