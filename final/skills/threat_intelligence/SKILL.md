---
name: threat-intelligence
description: Select passive reputation tools for a validated indicator or an approved public IP from local log analysis.
---

### Choose tools for the indicator and mode

- **Public IPv4 or IPv6** — use `check_abuseipdb` for recent abuse reports and
  `check_otx` for pulse associations. In demo mode, `check_virustotal` also
  has synthetic IP fixtures.
- **Domain** — use `check_otx`. Use VirusTotal domain fixtures in demo mode.
- **HTTP or HTTPS URL** — use `check_virustotal` for an existing report or
  `check_otx` for pulse associations. Use only a validated, approved URL and
  keep possible secrets out of model context and third-party requests.
- **MD5, SHA-1, or SHA-256** — use `check_virustotal` or `check_otx` with
  the hash alone.

Live VirusTotal IP and domain queries are disabled because they can initiate
provider scanning. Keep private and reserved IPs local. Demo may query
checked-in documentation-address fixtures. Use only the discovered passive
lookup tools and the host-approved indicator values.

### Decide whether to follow up

Read the first result before choosing another tool. Try a different eligible
source if the first result lacks useful evidence, if a positive signal needs
corroboration, or if the sources appear to disagree. Preserve each source's
status and observed counts. Distinguish engine verdicts, recent abuse
reports, and community pulse associations. Overlapping reports may share an
origin. An unavailable result or zero reports leaves uncertainty.

Return source names, lookup statuses, observed statistics, and any
limitations, with demo and live evidence clearly labeled.
