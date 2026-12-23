---
'cypher-brain': patch
---

Raise the `follow-redirects` override from 1.16.1 to 1.16.3. This fixes an
information-disclosure advisory in which request headers could be forwarded to
a different origin after a redirect (CVE-2026-116689). `follow-redirects` is
pulled in through `axios`. Patch release only; nothing changes for CLI users.
