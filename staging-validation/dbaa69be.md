# Staging validation: fix/1.4.11-godebug-invalidptr

## Change

Sets `GODEBUG=invalidptr=0` in the confidential-workflows enclave image, which
turns off the Go runtime's invalid-pointer check in the garbage collector and
the stack copier. Ships in the confidential-workflows enclave only; the EIF
gets new measurements.

## Validation steps

- Deploy the new confidential-workflows enclave image to the existing staging
  environment and confirm all enclaves come up and reach quorum.
- Soak it there under the existing workload for at least 72 hours, leaving the
  pods untouched for the whole period.
- Watch the existing confidential-workflows canaries over the soak.
- Watch the enclave container restart count on the confidential-workflows pods
  over the soak.

## Success criteria

- Canaries stay green, with execution success rate and latency in line with
  the previous build.
- No enclave restarts on the confidential-workflows pods for the whole soak.

## Edge cases and risks

- The setting applies to the whole enclave app process, so the runtime no
  longer stops the process when it meets an invalid pointer value.
- Nothing reports the setting at runtime. `TestImageGodebug` covers the value
  in the image definition.
- A rollout during the soak restarts the soak.
- Rollback: redeploy the previous enclave release.

## Staging result

<!-- Optional at PR time. After the release soaks in staging, record what you
observed and set "Staging Validated" in the release changelog. -->
