# Frontend audit exceptions

`npm run audit` in `frontend/scanalyze-frontend-ui` runs
`scripts/audit-gate.mjs`. The gate keeps `npm audit --audit-level=low` as the
source of truth. It adds one narrow, time-boxed path for advisories that have no
fixed release, so a single unfixable build-tool advisory does not block every
pull request.

## Rules

- **Production dependencies get no exceptions.** `npm audit --omit=dev` must
  report no advisory at all.
- **The full tree may report only listed advisories.** Each entry in
  `audit-exceptions.json` names one GitHub advisory and one package, has scope
  `development`, and lasts at most 30 days from `granted`. A grant cannot be
  dated in the future.
- **An expired entry fails the gate.** Renewing it needs a new review: a new
  `granted` date, an updated reason and code-owner approval.
- **Stale entries are reported.** An entry that no longer matches an advisory
  prints a warning. Remove it in the change that updates the lockfile.
- **Everything else fails.** Any other advisory, an npm error or an unreadable
  report fails the gate, as before.

`tests/unit/audit-gate.test.mjs` covers these rules, and
`tests/test_gug95_frontend_source_contract.py` pins the audit arguments, the
30-day limit and the closed format of the exception file.

## Current exceptions

There are no active exceptions. GitHub withdrew the previous picomatch
[advisory GHSA-fc5q-39xc-vjpf](https://github.com/advisories/GHSA-fc5q-39xc-vjpf).

## Removing an exception

When a fixed release ships, update the lockfile as in PR #133. When an
advisory is withdrawn, verify the existing resolution against the audit.
Run `npm run audit` and remove the stale entry from the JSON file and this page.

## Rollback

Revert the affected dependency and exception changes together, then rerun
`npm run audit` against the restored lockfile.
