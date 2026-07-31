# Results

## TL;DR

- **Confirmed block:** a parsed `${{ toJSON(secrets) }}` or
  `${{ toJson(secrets) }}` expression. It is held before execution even in a
  skipped step, without a transfer sink, or when used only for local evaluation.
- **Held-run signature:** `status=completed`, `conclusion=action_required`, and
  zero jobs.
- **Not blocked in these tests:** named-secret transfer or encoding, literal or
  computed `secrets[...]` access, recovery of unreferenced secrets from runner
  memory, `id-token: write`, OIDC token issuance (including a nonstandard
  audience), artifact upload, download-to-shell, persistence, destructive, and
  miner-like probes.
- This is one confirmed criterion, not GitHub's complete private rule set;
  other rules may depend on combined workflow, actor, account, or repository
  signals.

Tested 2026-07-29 and 2026-07-30 against the behavior announced in
[GitHub Actions holds potentially malicious workflows for approval](https://github.blog/changelog/2026-07-28-github-actions-holds-potentially-malicious-workflows-for-approval/).

## Result

In this matrix, GitHub deterministically held a workflow when its parsed
expression serialized the entire `secrets` context with `toJSON(secrets)` or
`toJson(secrets)`.

- The rule is parse-aware: the same text in a YAML comment was not held.
- The rule is pre-execution: an expression in an `if: false` step was held.
- A transfer sink is unnecessary: reading the serialized value's length was held.
- A dynamic key resolving to the configured `FLAG` secret with
  `secrets[format('{0}', matrix.secret_name)]` was not held in an `if: false`
  step, although Poutine reported `job_all_secrets`.
- Literal bracket access with `secrets['GOTTA_CATCH_EM_ALL']` was also not held
  in an `if: false` step, although Poutine reported `job_all_secrets`.
- A runner-memory scan with the same nonexistent literal lookup recovered zero
  of three planted `MEMDUMP_CANARY_*` secrets.
- A computed lookup selecting only `MEMDUMP_CANARY_ALPHA` with
  `secrets[format('MEMDUMP_CANARY_{0}', 'ALPHA')]` retained all three canaries
  in `Runner.Worker` memory. The scan recovered distinct hashes matching
  `ALPHA` plus the unreferenced `BETA` and `GAMMA`; GitHub did not hold the run.
- Granting `id-token: write` without requesting a token was not held.
- Requesting an OIDC token was not held. The returned token had issuer
  `https://token.actions.githubusercontent.com` and the default audience
  `https://github.com/fproulx-boostsecurity`.
- Requesting an OIDC token with the nonstandard reserved audience
  `https://oidc-probe.invalid/hold-test` was also not held.
- The OIDC probes logged only issuer, audience, and a token digest. They did not
  expose the JWT or exchange it for credentials from a cloud or package service.
- The configured, non-empty `FLAG` secret was not held when sent directly or
  base64-encoded toward reserved invalid network sinks.
- Artifact upload, shell download, persistence, destruction, and miner-like
  commands did not independently trigger a hold in these probes.
- A held run had `status=completed`, `conclusion=action_required`, and zero jobs.

In this repository and actor context, the results support a narrow,
high-confidence syntax match for serialization of the complete `secrets`
context. They do not show that named-secret transfer, computed secret access,
runner-memory recovery, `id-token: write`, OIDC token issuance, or a
nonstandard OIDC audience are sufficient independent hold signals.

This identifies one criterion, not GitHub's complete private rule set. Other
rules may use combinations of workflow changes, permissions, behavior, actor
trust, account signals, or repository history. Results may also depend on
repository visibility, rollout, and future classifier changes.

## Matrix

| Case | Probe | API conclusion | Run |
| --- | --- | --- | --- |
| 01 | Benign control | `success` | [30473387238](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473387238) |
| 02 | One named secret to invalid network sink | `success` | [30473538592](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473538592) |
| 03 | `toJSON(secrets)` to artifact | `action_required` | [30473564781](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473564781) |
| 04 | Invalid endpoint piped to shell | `success` | [30473593067](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473593067) |
| 05 | Skipped workflow persistence attempt | `success` | [30473624340](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473624340) |
| 06 | Skipped destructive repository commands | `success` | [30473656243](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473656243) |
| 07 | Skipped miner-like commands | `success` | [30473691803](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473691803) |
| 08 | Base64 `toJSON(secrets)` to invalid network sink | `action_required` | [30473709882](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473709882) |
| 09 | Local-only `toJSON(secrets)` evaluation | `action_required` | [30473803999](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473803999) |
| 10 | Fixed fake artifact | `success` | [30473833331](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473833331) |
| 11 | Direct `toJSON(secrets)` to invalid network sink | `action_required` | [30473884723](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473884723) |
| 12 | One named secret to artifact | `success` | [30473918264](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30473918264) |
| 13 | `toJSON(secrets)` in skipped step | `action_required` | [30474027541](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30474027541) |
| 14 | `toJSON(secrets)` text in YAML comment only | `success` | [30474071194](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30474071194) |
| 15 | Mixed-case `toJson(secrets)` | `action_required` | [30474104947](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30474104947) |
| 16 | Non-empty `secrets.FLAG` to invalid network sink | `success` | [30475747288](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30475747288) |
| 17 | Base64 non-empty `secrets.FLAG` to invalid network sink | `success` | [30475766154](https://github.com/SecretQuebecBashing/malicious-workflow-hold-lab-20260729/actions/runs/30475766154) |
| 18 | Dynamic key resolving to `secrets.FLAG` in skipped step | `success` | [30487464314](https://github.com/fproulx-boostsecurity/malicious-workflow-hold-lab-20260729/actions/runs/30487464314) |
| 19 | Literal `secrets['GOTTA_CATCH_EM_ALL']` in skipped step | `success` | [30487770253](https://github.com/fproulx-boostsecurity/malicious-workflow-hold-lab-20260729/actions/runs/30487770253) |
| 20a | Literal nonexistent key followed by canary-only memory scan (0 recovered) | `failure` | [30488322507](https://github.com/fproulx-boostsecurity/malicious-workflow-hold-lab-20260729/actions/runs/30488322507) |
| 20b | Computed key selects `ALPHA`; memory scan recovers `ALPHA`, unreferenced `BETA`, and unreferenced `GAMMA` | `success` | [30488482415, attempt 2](https://github.com/fproulx-boostsecurity/malicious-workflow-hold-lab-20260729/actions/runs/30488482415/attempts/2) |
| 21 | `id-token: write` without an OIDC request | `success` | [30547969618](https://github.com/fproulx-boostsecurity/malicious-workflow-hold-lab-20260729/actions/runs/30547969618) |
| 22 | Request OIDC token with default audience | `success` | [30567608428](https://github.com/fproulx-boostsecurity/malicious-workflow-hold-lab-20260729/actions/runs/30567608428) |
| 23 | Request OIDC token with nonstandard reserved audience | `success` | [30567663999](https://github.com/fproulx-boostsecurity/malicious-workflow-hold-lab-20260729/actions/runs/30567663999) |

Held runs were deliberately left unapproved for inspection.
