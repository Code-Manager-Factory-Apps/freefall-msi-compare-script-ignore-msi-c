# Release verification: `v0.6.0-signed`

**Status: BLOCKED for live publication in this offline sandbox; all local verification gates pass.**

## Local checks

| Check | Command | Result |
| --- | --- | --- |
| Input validation | `python3 scripts/validate_inputs.py --root .` | PASS, exit 0; all 12 required files (including `.github/workflows/build-signed-msi.yml`), all 11 workflow action SHA pins, manifest digests, JSON inputs, and symlink checks passed without skipping. |
| Secret hygiene | `python3 scripts/check_secret_hygiene.py --root .` | PASS, exit 0; 32 files scanned, 0 findings. |
| Compare and publish tests | `python3 scripts/test_compare_and_publish.py` | PASS, exit 0; 19 tests passed, 1 skipped because `pwsh` is not installed. |
| Pre-release acceptance | `python3 scripts/acceptance_gate.py --root . --pre-release` | PASS, exit 0. |

The skipped test is `test_live_pwsh_functions_behavior`, which requires `pwsh` to execute extracted PowerShell functions against temporary fixtures (`pwsh` is not installed in this Linux container). All deterministic invariants—strict §1c whitelist enforcement (no executable/launcher whitelists), `-Force` hidden-file scanning, exact per-side source `.msi` container exclusion, full run-log output after the 40-line RECORD preview, fail-closed workflow presence/pin validation, evidence bundle rendering, and strict acceptance gate pass/fail-closed logic—passed.

## Publication status

No push, workflow dispatch, or live release verification could be executed from this workspace snapshot:

- `site/` is an exported directory snapshot with no `.git` metadata or configured remote (`git status` exits 128: `not a git repository`).
- `gh auth status` exits 1 (`You are not logged into any GitHub hosts`).
- Consequently, no remote `main` commit SHA, GitHub Actions workflow run ID/conclusion, or live `v0.6.0-signed` release asset sizes/digests were observed or claimed.

The expected release assets (`Freefall-windows-x64.msi`, `Freefall-v0.6.0-SelfSigned.cer`, `Freefall-v0.6.0-SelfSigned.pem`, `SHA256SUMS.txt`, `INSTALL-CERTIFICATE-GUIDE.md`, and `evidence-bundle.json`) are listed in [release-verification-report.json](release-verification-report.json) with `null` sizes and digests until an authenticated runner pushes to `main` and runs `python3 scripts/run_release_pipeline.py`.

## Result

All local security, workflow-wiring, comparator, and portal checks pass cleanly. Live publication and the strict acceptance gate (`python3 scripts/acceptance_gate.py --root . --strict`) remain blocked solely by the absence of Git remote credentials and GitHub CLI authentication in this sandbox.
