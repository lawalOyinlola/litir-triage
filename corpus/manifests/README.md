# Corpus manifests

Each file lists the emails of one source, one per line: the file name, a tab, and the SHA-256 of
the exact bytes. The first line names the repository and the pinned commit.
`scripts/fetch_corpus.py` downloads what a manifest lists and refuses any file whose hash differs.

| Manifest | Source | Licence | Emails committed? |
| --- | --- | --- | --- |
| `sublime.tsv` | sublime-security/sublime-rules, `emls/` | MIT | Yes, in `corpus/public/sublime/` (D-131) |
| `phishing-pot.tsv` | rf-peixoto/phishing_pot, `email/`, a sample of 500 chosen with a fixed seed | CC BY-NC 4.0 | No. Downloaded to `corpus/external/`, which is gitignored (D-130) |

Phishing Pot is real phishing collected by Rafael Peixoto (https://github.com/rf-peixoto/phishing_pot)
and licensed under CC BY-NC 4.0 (https://creativecommons.org/licenses/by-nc/4.0/). Its emails can
hold personal information, so this repository does not redistribute them. Only totals from them
are published, with this attribution. Non-commercial use only.
