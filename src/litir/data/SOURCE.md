# Vendored data

| File | Source | Version | SHA-256 | Licence |
| --- | --- | --- | --- | --- |
| `rdap-dns.json` | IANA RDAP bootstrap for domains: `hxxps[://]data[.]iana[.]org/rdap/dns[.]json` | 1.0, published 2026-12-02 | `18cbb40fc575062599a4be8e1fdecd84717cf512cab3b31dfdc785023020926c` | IANA data, public; no licence terms on the file |
| `confusables.txt` | Unicode, UTS #39 security data: `hxxps[://]www[.]unicode[.]org/Public/18[.]0[.]0/security/confusables[.]txt` | 18.0.0 (dated 2026-08-06) | `6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92` | Unicode License v3, in `LICENSE-unicode.txt` |

The files are unchanged; the URLs above are defanged, as everywhere in this repository. The tests check each hash, so an edit or a different version
fails the tests. To update: download the new version from its numbered folder, replace the file,
and change the version and the hash here and in the test.
