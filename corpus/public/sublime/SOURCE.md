# Source: sublime-rules sample emails

- Repository: https://github.com/sublime-security/sublime-rules (folder `emls/`)
- Commit: `84d2d7f0a590229d8586ec3460a11983b299a75a`
- Licence: MIT, Copyright (c) Sublime Security. See the repository's `LICENSE`.
- Copied unchanged (D-131): defanging would change the bytes and break the DKIM and link checks.
  `.gitattributes` keeps Git from changing their line endings.
- Hashes: `corpus/manifests/sublime.tsv`. Rebuild with `uv run scripts/fetch_corpus.py sublime`.

These are phishing samples. Do not open them in a mail client or a browser.
