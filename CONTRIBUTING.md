# Contributing

Thank you for your interest in `simple-container-agent`. This project
follows test- and contract-driven development; every change lands with its
test, and the documentation stays in lock-step with the code.

## Getting started

- Go 1.25+ and `make`.
- Clone this repository and the sibling `simple-container-agent-docs`
  repository next to it; several docs-drift tests compare the code against
  the published guide.

## The ground rules (TDD)

1. Write a failing test that expresses the new behaviour first.
2. Make it pass with the smallest change that works.
3. Refactor, keeping the tests green.

The test suite is the contract. When you touch the API surface, update the
guide fixtures and the OpenAPI spec in the same change, and make sure the
drift checks pass — the code and docs are one artifact.

## What you should run before pushing

```bash
make fmt-check   # gofmt -l must be empty
make vet         # go vet ./...
make lint        # golangci-lint (skipped if not installed)
make test-race   # the whole suite under the race detector
make cover       # test-race + the coverage floor of each package
make check       # fmt-check + vet + lint + cover + sh-check + install-test
```

`make check` is the merge gate. If it fails on a PR, so does the PR.

If your change touches shell scripts, run `make sh-check` (POSIX `sh -n`
plus `dash -n`). Nothing but a perfectly clean `make check` is good enough
to merge.

## Coverage

`hack/coverage/floors.txt` holds the least coverage of each package, and
`make cover` (part of `make check` and CI) fails when a package drops below
it. A new package needs 80 %. After you add tests, run `make cover-update`
and commit the raised floors with them; it never lowers one. To lower a
floor, edit the file and give the reason in the commit message.

## Tests for docs and the contract

The guard tests keep documentation honest:

- `TestGuide_*` (`pkg/apitypes`) verify that the JSON examples marked in
  the API guide decode strictly into the matching API types and round-trip
  unchanged. If you change a type, update the guide's marked examples in
  the same commit.
- `TestOpenAPI_CoversAllRoutes` (`pkg/client`) verifies the OpenAPI spec
  matches `apiserver.Routes()` in both directions.
- `TestDocs_LinksResolve` and `TestDocs_MakeTargetsMentionedExist`
  (`internal/docsdrift`) refuse broken links and nonexistent `make`
  targets.
- `TestContract_*` (`pkg/client`) verify every server route has a client
  method.

Add or update the relevant one whenever you change user-visible behaviour.

## How to work on the sprint

Sprint plans and per-task checklists live in the private
`simple-container-agent-docs` repository under
`sprints/00001-initial-implementation/`. Work one task at a time, keep its
Done section up to date, and tick the checklist item only when the task's
own acceptance criteria pass (including its VM integration tests, if any).

## Commit messages

Format (the convention used across this repo):

```
area: imperative summary, lowercase, <= 72 characters

Optional body. Explain the why, not just the what. Reference issues you fix.
```

Prefixes used here: `task NNN`, `docs`, `fix`, `refactor`, `test`. Examples:

```
task 43: backup archive format + client-side encryption

docs: document the backup archive format and wire type
```

Commit each complete task separately so the sprint history stays readable.
Never commit half-finished work under a task's name.

## Licensing and origin

All contributions are licensed under Apache-2.0 (see `LICENSE`). A
`NOTICE` file records third-party material as applicable. If you copy code
or wording from elsewhere, include its provenance in the commit message.
