# Litir Triage

Phishing triage for SigKollect, a fictional payments company. A deterministic engine reads a raw
email and gives a verdict with the rules that fired and defanged indicators. Later, a local LLM
assistant explains the verdict, and the design limits what it can do when an email takes control of
it.

**Status:** milestone 1 (the analyzer): the engine, the `litir analyze` command, the benign set,
CI and the triage UI work. The UI builds as a static, read-only demo (`ui/README.md`), live at
<https://litir.lawaloyinlola.com>. Offline and untuned, the rules flag 15.0% of the 506-email phishing tier and 23.3% of
the 30-email benign set (`corpus/benign/README.md`). The milestone 2 assistant does not exist
yet. See `tasks/todo.md`.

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

The 6 `sublime-rules` sample emails and the 30 synthetic legitimate emails of the benign set
are in the repository. The Phishing Pot sample is not
redistributed (CC BY-NC 4.0); the script downloads exactly the files in
`corpus/manifests/phishing-pot.tsv` and refuses any whose hash differs. It takes a few minutes.

## Run

```bash
uv run litir analyze corpus/public/sublime/fedex_brand_impersonation.eml  # one email: its verdict as JSON
uv run litir analyze corpus/  # every email, then the detection and false-positive rates (corpus/tiers.yml)
uv run litir analyze corpus/ --json > verdicts.jsonl  # one JSON verdict per line
uv run litir analyze message.eml --live --receiver receiver.yml  # with DNS, RDAP and intel lookups
```

Without `--live`, nothing leaves the machine: SPF, DKIM, DMARC and ARC show "not checked", and
there is no domain age and no URLhaus or VirusTotal lookup. With `--live`, the sender's DNS
server and the domain's registry can see that someone is reading the email, and each intel key
set in `.env` is used. **With an intel key set, every link in the email is sent in full to URLhaus
or VirusTotal, query string included.** A link in legitimate mail can carry the recipient's
address or a sign-in token, and VirusTotal's base64url form of the link hides nothing: it decodes
back to the link. Attachments are looked up by their SHA-256 only and are never uploaded. `--receiver` names your own mail servers, so SPF checks the right hop:
copy `receiver.example.yml`. The verdict format is in `docs/data-model.md`.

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
- `docs/threat-model.md`: the milestone 2 assistant, its trust boundaries and the attacks it is built to fail
