# Release verification: `v0.6.0-signed`

**Status: BLOCKED for publication; all requested local gates passed.**

## Local checks

| Check | Command | Result |
| --- | --- | --- |
| Input validation | `python3 scripts/validate_inputs.py --root .` | PASS, exit 0; all 11 required files, action pins, manifest digests, JSON inputs, and symlink checks passed. |
| Secret hygiene | `python3 scripts/check_secret_hygiene.py --root .` | PASS, exit 0; 34 files scanned, no findings. |
| Compare and publish tests | `python3 scripts/test_compare_and_publish.py` | PASS, exit 0; 19 tests passed, 1 skipped because `pwsh` is not installed. |
| Pre-release acceptance | `python3 scripts/acceptance_gate.py --root . --pre-release` | PASS, exit 0. |

The skipped test was `test_live_pwsh_functions_behavior`, which executes extracted PowerShell functions against fixtures. The remaining deterministic checks passed. The strict acceptance gate was not run because no live release could be verified.

## Publication status

No push or workflow run was attempted. `git remote -v` returned no configured remotes, `gh auth status` exited 1 with “You are not logged into any GitHub hosts,” and this lane is explicitly prohibited from running `git push`. The current local branch is `slice/04-verify-release-readiness-pub` at `f18787bcb344d3546fea99b32e9333bf41e65c2f`; this is not verified as remote `main`.

As a result, there is no verified workflow run ID or conclusion, and the `v0.6.0-signed` release was not inspected. The expected MSI, public certificate, and evidence bundle asset names are listed in [release-verification-report.json](release-verification-report.json); their presence, sizes, and digests are unverified and left null. No live release evidence or asset sizes are claimed.

## Result

Local readiness checks pass, but the release readiness goal is not complete: no green `main` run or published release was observable from this lane. The observed environment and authorization blockers prevent verifying the release or satisfying the strict acceptance gate.
