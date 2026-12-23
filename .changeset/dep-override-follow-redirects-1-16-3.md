---
'cypher-brain': patch
---

Raise the `follow-redirects` override from 1.16.1 to 1.16.3 (CVE-2026-116689,
request headers forwarded to a different origin after a redirect). The override
governs this repository's own Bun install: the build, the tests, and any code
bundled into `dist`. `follow-redirects` reaches the CLI through `axios`, which
stays an external dependency, so an npm install of the published package
resolves it from `axios`'s own range (`^1.16.0`); a fresh install already gets
1.16.3 or later, while an existing lockfile needs `npm update follow-redirects`.
With the fixed version, a request that follows a cross-origin redirect no longer
carries the sensitive headers of the original request.
