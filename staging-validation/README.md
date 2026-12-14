# Staging validation

Every PR must include the staging-validation sections in its **description**.
CI (`.github/workflows/staging-validation.yaml`) fails the PR otherwise.

Copy the sections from `TEMPLATE.md` into the PR body. Required sections:
**Change**, **Validation steps**, **Success criteria**, **Edge cases and
risks**. Each needs real content; HTML comments don't count. **Staging result**
is optional at PR time and is filled in once the release has soaked in staging.

Keep the sections to what a reviewer needs: avoid internal infrastructure
details, cluster or region names, and deployment process steps.

```sh
make check-staging-validation                  # check this PR's description
PR_BODY_FILE=/path/to/body.md make check-staging-validation   # check a file
make staging-validation-notes PREV=<ref>       # release notes from historical files
```

PRs opened by bots, and PRs labelled `no-staging-validation` (docs-only,
CI-only, test-only changes), skip the check.

The `.md` files in this directory record validation for releases cut before
validation moved into PR descriptions; the release-notes script reads them.
