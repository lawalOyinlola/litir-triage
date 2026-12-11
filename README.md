# Litir Triage

Phishing triage for SigKollect, a fictional payments company. A deterministic engine reads a raw
email and gives a verdict with the rules that fired and defanged indicators. Later, a local LLM
assistant explains the verdict, and the design limits what it can do when an email takes control of
it.

**Status:** milestone 1 (the analyzer) has started. Nothing runs yet beyond the package scaffold.
See `tasks/todo.md`.

## Requirements

- macOS or Linux
- [uv](https://docs.astral.sh/uv/) (it installs Python 3.13 for this project)

## Set up

```bash
git clone <this repository>
cd litir-triage
uv sync
cp .env.example .env    # optional: threat-intel keys, see the comments in the file
uv run scripts/fetch_corpus.py phishing-pot   # optional: 500 real phishing emails, about 60 MB
```

The 6 `sublime-rules` sample emails are in the repository. The Phishing Pot sample is not
redistributed (CC BY-NC 4.0); the script downloads exactly the files in
`corpus/manifests/phishing-pot.tsv` and refuses any whose hash differs. It takes a few minutes.

## Run

```bash
uv run litir
```

The `analyze` command arrives with task 11.

## Environment variables

| Variable | Needed for | Required |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | Hash and URL lookups on VirusTotal | No; the engine runs without lookups |
| `ABUSECH_AUTH_KEY` | URLhaus lookups (MalwareBazaar later) | No |

## Checks

```bash
uv run pytest        # tests (the Phishing Pot test skips until the sample is fetched)
uv run ruff check .  # lint
```

CI runs both, plus a Gitleaks scan of the git history, on every pull request
(`.github/workflows/ci.yml`).

## Safety

The sample emails are real phishing or written to act like it. Do not open them in a mail client
or a browser, and do not run any attachment. The engine reads them as bytes and extracts text only.

## Licence

- The code and the docs: MIT, see `LICENSE`.
- The six sublime-rules sample emails in `corpus/public/sublime/`: MIT, Copyright (c) 2025
  Sublime Security, see the `LICENSE` in that folder.
- The Phishing Pot emails are not in this repository. `scripts/fetch_corpus.py` downloads them
  under their own licence, CC BY-NC 4.0: non-commercial use only. See `corpus/manifests/README.md`.

## Docs

- `docs/prd.md`: what it does, for whom, what done means, and what it will not do
- `docs/stack.md`: each tool and why
- `docs/data-model.md`: the verdict format
