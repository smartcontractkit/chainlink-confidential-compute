# Staging validation: confidential-workflows HTTP payload limit (cw-http-payload-limit)

## Change

The confidential-workflows enclave's generic outbound HTTP fetcher (`httpfetch`)
caps both request and response bodies at 10 MiB, matching the enclave's shared
payload ceiling. Oversized bodies fail with `request body exceeds maximum allowed
size` / `response body exceeds maximum allowed size`, and the executor classifies
both as user errors (`OriginUser`, `InvalidArgument`) instead of system failures.

The limit ships in the confidential-workflows enclave image. The user-error
classification ships in the capability plugin (`capabilities/framework`) that runs
on chainlink nodes; both must be deployed for the full behaviour.

## Validation steps

1. Deploy the updated confidential-workflows enclave image and a chainlink node
   build that includes the `capabilities/framework` change to staging zone-a.
2. Let the existing confidential-workflows canaries run for a soak window:
   `cn_confidentialworkflows_a`, `cn_cw_httpget_a`, `cn_cw_chainwrite_a`. Their
   http-actions calls use small bodies and must be unaffected.
3. Optional positive-path check: deploy a one-off smoke workflow using the same
   pattern as the redaction smoke (`tests/e2e/cmd/http-trigger` + a minimal
   workflow) whose only step is `http.SendRequest` GET on
   `https://httpbingo.org/bytes/10485761` (10 MiB + 1). This exceeds the response
   cap without sending a large request body. Delete the smoke workflow afterwards.
4. For the smoke execution, inspect the failed step in `cre_staging execution
   events/logs` and the workflow-node/enclave host logs, and check the capability
   and engine error metrics in Grafana for the UTC window.

## Success criteria

- Canaries remain at 100% success for the soak window.
- If the smoke is run, the execution fails with
  `response body exceeds maximum allowed size (10485760 bytes)`.
- If the smoke is run, the failure is attributed to
  `platform_engine_capabilities_user_errors` with no corresponding increase in
  `platform_engine_capabilities_failures`, and no system-error alert fires for
  that execution or enclave.
- If the smoke is skipped, staging evidence is canary-only; the limit and its
  user-error classification are covered by the unit tests in
  `httpfetch`, `app`, and `capabilities/framework`.

## Edge cases and risks

- Deploying the enclave without the chainlink executor change reports oversized
  bodies as system failures until the nodes roll.
- The 10 MiB response cap is measured before the enclave response is serialized
  (JSON/base64), so a response close to the cap can still exceed
  `MaxEnclaveResponseBodyBytes` and fail later with a system error. Roll back the
  enclave image if a legitimate workflow hits the new limit.
- `httpbingo.org/bytes` may be unreachable from staging or may cap its output;
  distinguish that from the intended size error before treating the smoke as
  failed.

## Staging result

Pending.
