# Vendored data

| File | Source | Version | SHA-256 | Licence |
| --- | --- | --- | --- | --- |
| `rdap-dns.json` | IANA RDAP bootstrap for domains: `hxxps[://]data[.]iana[.]org/rdap/dns[.]json` | 1.0, published 2026-12-02 | `18cbb40fc575062599a4be8e1fdecd84717cf512cab3b31dfdc785023020926c` | IANA data, public; no licence terms on the file |
| `confusables.txt` | Unicode, UTS #39 security data: `hxxps[://]www[.]unicode[.]org/Public/18[.]0[.]0/security/confusables[.]txt` | 18.0.0 (dated 2026-08-06) | `6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92` | Unicode License v3, in `LICENSE-unicode.txt` |
| `url_shorteners.txt` | Sublime Security `static-files`, commit `7a54046e` (2026-12-08): `hxxps[://]github[.]com/sublime-security/static-files` | 363 entries | `330140fcb79be47cdf89ea81e72262cd48cd4f638f20d6cce4fcb391cf8763e4` | MIT, in `LICENSE-sublime.txt` |
| `free_file_hosts.txt` | Sublime Security `static-files`, commit `7a54046e` (2026-12-08): `hxxps[://]github[.]com/sublime-security/static-files` | 212 entries | `fcb932eeb7201b0669b1f714f8f05315546d19d8beeaf9859c7388ea43e4952e` | MIT, in `LICENSE-sublime.txt` |
| `free_subdomain_hosts.txt` | Sublime Security `static-files`, commit `7a54046e` (2026-12-08): `hxxps[://]github[.]com/sublime-security/static-files` | 315 entries | `4e40b315b83dd694892ce7b8232ac02c76d406a75b1eaafa4d5769b353278392` | MIT, in `LICENSE-sublime.txt` |
| `file_extensions_executables.txt` | Sublime Security `static-files`, commit `7a54046e` (2026-12-08): `hxxps[://]github[.]com/sublime-security/static-files` | 41 entries | `795cabdb0a2b3f4d385ae5d18323323f1648118c1fa716763b44d561928b46b6` | MIT, in `LICENSE-sublime.txt` |
| `file_extensions_macros.txt` | Sublime Security `static-files`, commit `7a54046e` (2026-12-08): `hxxps[://]github[.]com/sublime-security/static-files` | 22 entries | `7415980899b3d9d9811622c05ad4b9cff06ddc49878ab5408b4df5a203aea1ab` | MIT, in `LICENSE-sublime.txt` |
| `file_extensions_common_archives.txt` | Sublime Security `static-files`, commit `7a54046e` (2026-12-08): `hxxps[://]github[.]com/sublime-security/static-files` | 10 entries | `b1159d53f5cebdf0e328ff80973d6090325bae1fa046dd3c3f74a7b55d11d126` | MIT, in `LICENSE-sublime.txt` |

The files are unchanged; the URLs above are defanged, as everywhere in this repository. The tests check each hash, so an edit or a different version
fails the tests. To update: download the new version from its numbered folder, replace the file,
and change the version and the hash here and in the test. Sublime's lists have no versions: take
them at a named commit and record it.
