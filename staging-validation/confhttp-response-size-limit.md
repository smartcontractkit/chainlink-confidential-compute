# Staging validation: confidential-http response size limit (fix-confhttp-response-size-limit)

## Change

`SendRequest` in the confidential-http capability now enforces
`PerWorkflow.ConfidentialHTTP.ResponseSizeLimit` (default 100KB) and returns a
public `LimitExceeded` user error for oversized responses. Previously only the
enclave's 10MB cap applied. Ships in the confidential-http capability plugin.

## Validation steps

1. Existing confidential-http canaries.
2. Optional: run a smoke workflow whose `ConfidentialHTTP.SendRequest` fetches a
   >100KB body and inspect the execution error.

## Success criteria

- Canaries stay at 100% success.
- The smoke execution fails with a `LimitExceeded` user error, with no
  `Unavailable` system error and no "Capability Failures on 4+ Nodes" alert.

## Edge cases and risks

- During a staged rollout, upgraded nodes return the limit error while older nodes
  return the body, so affected workflows may fail consensus until all nodes upgrade.
- Legitimate workflows needing >100KB responses need a per-org/workflow setting
  override; roll back if a canary or known workflow hits the limit.