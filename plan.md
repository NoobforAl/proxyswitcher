# Remaining checks

The December 2026 bug fixes and package updates are on `main`. Unit tests, race
tests, lint, `make dev-check`, the lab build and gosec passed on the final code.
These checks still need to be run:

1. **`make lab`**: runs real scanners (ffuf, sqlmap, nuclei, Scrapy, ZAP,
   Dastardly) in Docker. It has not been run since the scanner relay in
   `internal/forward/relay.go` changed. It downloads several GB. Look for `FAIL`
   lines in `test/lab/out/results.txt`. To run only some steps, use for example
   `make lab LAB="ffuf sqlmap failover"`.
2. **`make security`**: `govulncheck` could not run on the last commit, because
   vuln.go.dev answered 403. It found nothing on the commit before it, and the
   dependencies have not changed since.

Delete this file once both pass.
