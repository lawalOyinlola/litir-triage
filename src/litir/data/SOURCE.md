# Vendored data

| File | Source | Version | SHA-256 | Licence |
| --- | --- | --- | --- | --- |
| `confusables.txt` | Unicode, UTS #39 security data: `https://www.unicode.org/Public/18.0.0/security/confusables.txt` | 18.0.0 (dated 2026-08-06) | `6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92` | Unicode License v3, in `LICENSE-unicode.txt` |

The file is unchanged. `tests/test_sender.py` checks the hash, so an edit or a different version
fails the tests. To update: download the new version from its numbered folder, replace the file,
and change the version and the hash here and in the test.
