# Staging validation: cre-6798-dispatcher-per-don-config

## Change

The confidential-workflows enclave sends capability and secrets requests with
the config of the workflow DON that signed the execution, and fills
`WorkflowDonName` / `WorkflowDONShardIndex` so the gateway routes them to that
DON. Today's config tracker still posts a single unnamed config, so staging
runs in legacy mode: requests carry no DON name or shard index and are
byte-identical to before.

## Validation steps

1. Existing confidential-workflows canaries in staging (capability calls and secrets).
2. Enclave logs: no `no enclave config for workflow DON` errors and no
   `relay-DON quorum not reached`.
3. Gateway / relay node logs: no confidential relay attestation or routing errors.

## Success criteria

- Canary success rate and latency unchanged from the previous release.
- None of the errors above appear.

## Edge cases and risks

- Needs core with chainlink-common #2476 on all workflow nodes (already
  deployed); older nodes would fail the attestation check once a DON name is set.
- DON names are only set after the multi-DON config tracker ships; until then
  only the legacy path runs.
- Roll back to the previous enclave image if canaries fail.

## Staging result

<!-- Optional at PR time. After the release soaks in staging, record what you
observed and set "Staging Validated" in the release changelog. -->
