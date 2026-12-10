# Synthetic emails

Written for Litir to test the rules that no public sample triggers. Every name is reserved
(D-135): `example.com`, `example.net` and `example.org` (RFC 2606) and `.test` (RFC 6761), so none reaches a real
person or host. MIT, like the rest of this repository.

| File | What it tests |
| --- | --- |
| `reply_to_mismatch.eml` | Reply-To on another organisation's domain |
| `reply_to_same_org.eml` | Reply-To on a subdomain of the From domain: not a mismatch |
| `return_path_mismatch.eml` | Return-Path on another organisation's domain |
| `address_in_display_name.eml` | A display name that holds a different address |
| `new_domain.eml` | A From domain registered nine days before the test date (the rule tests give fixed RDAP answers) |
| `link_text_mismatch.eml` | A link whose text names one organisation's domain and goes to another's |
| `link_text_matches.eml` | A link whose text names the same organisation it goes to: not a mismatch |
