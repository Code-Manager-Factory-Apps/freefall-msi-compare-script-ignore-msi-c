#!/usr/bin/env python3
"""Deterministic stdlib unittest suite for Freefall MSI compare and publish flow."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import acceptance_gate  # noqa: E402
import check_secret_hygiene  # noqa: E402
import render_evidence_bundle  # noqa: E402
import validate_inputs  # noqa: E402


def _extract_ps_functions(ps1_text: str) -> str:
    """Extract function definitions from compare-msi-contents.ps1 without running main."""
    marker = "\nif (-not (Test-Path -LiteralPath $SignedMsi))"
    idx = ps1_text.find(marker)
    if idx == -1:
        raise AssertionError("Could not locate main execution guard in compare-msi-contents.ps1")
    header = ps1_text[:idx]
    # Strip top-level param(...) block so the functions can be dot-sourced/eval'd directly.
    param_end = header.find("Set-StrictMode")
    if param_end == -1:
        raise AssertionError("Could not locate Set-StrictMode in compare-msi-contents.ps1")
    return header[param_end:]


def _write_json(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _make_valid_reviews() -> dict:
    return json.loads((REPO_ROOT / "data/reviews.json").read_text(encoding="utf-8"))


def _make_minimal_strict_repo(root: Path, *, vt_scan: dict | None = None, reviews: dict | None = None) -> None:
    """Populate a temporary repository tree with valid inputs for acceptance_gate --strict."""
    # Copy required scripts and workflow/data files.
    for rel in (
        "scripts/render_evidence_bundle.py",
        "scripts/acceptance_gate.py",
        "scripts/run_release_pipeline.py",
        "scripts/validate_inputs.py",
        "scripts/check_secret_hygiene.py",
        "scripts/vt_hash_lookup.py",
        "scripts/build-and-sign-msi.ps1",
        "scripts/verify-and-scan-msi.ps1",
        "scripts/compare-msi-contents.ps1",
        ".github/workflows/build-signed-msi.yml",
        "data/upstream-manifest.json",
    ):
        src = REPO_ROOT / rel
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    reviews_data = reviews if reviews is not None else _make_valid_reviews()
    _write_json(root / "data/reviews.json", reviews_data)

    digest = "a" * 64
    scans = [
        {"name": "Microsoft Defender", "scanner": "Microsoft Defender", "status": "clean"},
        {"name": "ClamAV", "scanner": "ClamAV", "status": "clean"},
        vt_scan
        if vt_scan is not None
        else {"name": "VirusTotal", "scanner": "VirusTotal", "status": "no_threats_found"},
    ]
    evidence = {
        "release": {
            "tag": "v0.6.0-signed",
            "msi_url": "https://example.invalid/Freefall-windows-x64.msi",
            "msi_sha256": digest,
            "downloaded_sha256": digest,
            "sha256_match": True,
        },
        "signatures": {
            "msi": {"valid": True, "status": "Valid"},
            "client_exe": {"valid": True, "status": "Valid"},
        },
        "diff": {"status": "PASS"},
        "scans": scans,
    }
    _write_json(root / "data/evidence.json", evidence)


class TestCompareMsiContentsInvariants(unittest.TestCase):
    """Static and (when pwsh is installed) live tests for scripts/compare-msi-contents.ps1."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ps1_path = SCRIPTS_DIR / "compare-msi-contents.ps1"
        cls.ps1_text = cls.ps1_path.read_text(encoding="utf-8")

    def test_parameters_include_optional_mirror_json(self) -> None:
        self.assertIn("[string]$SignedMsi", self.ps1_text)
        self.assertIn("[string]$UpstreamMsiUrl", self.ps1_text)
        self.assertIn("[string]$UpstreamSha256", self.ps1_text)
        self.assertIn("[string]$OutJson", self.ps1_text)
        self.assertRegex(self.ps1_text, r"\[Parameter\(Mandatory\s*=\s*\$false\)\]\s*\[string\]\$MirrorJson\s*=\s*''")

    def test_resolve_canonical_path_win32_pinvoke_and_trailing_sep(self) -> None:
        self.assertIn("function Resolve-CanonicalPath", self.ps1_text)
        self.assertIn("NativePathHelper", self.ps1_text)
        self.assertIn("GetLongPathNameW", self.ps1_text)
        self.assertIn("[System.PlatformID]::Win32NT", self.ps1_text)
        self.assertIn("[System.IO.Path]::GetFullPath", self.ps1_text)
        self.assertIn("^[A-Za-z]:[\\\\/]$", self.ps1_text)

    def test_extracted_inventory_exact_source_msi_exclusion_force_and_prefix_assert(self) -> None:
        self.assertIn("function Get-ExtractedInventory", self.ps1_text)
        self.assertIn("[string]$SourceContainerName", self.ps1_text)
        self.assertIn("Get-ChildItem -LiteralPath $canonicalRoot -File -Recurse -Force | Sort-Object FullName", self.ps1_text)
        self.assertIn("if (-not $canonicalFile.StartsWith($expectedPrefix, $prefixCmp))", self.ps1_text)
        # Only the exact extraction-root source .msi container is skipped; extra root *.msi and nested sub/*.msi are NOT ignored.
        self.assertIn("$rel.IndexOf('/') -lt 0", self.ps1_text)
        self.assertIn("[string]::Equals($rel, $expectedContainerLeaf, [System.StringComparison]::OrdinalIgnoreCase)", self.ps1_text)
        self.assertNotIn("(?i)^[^/]+\\.msi$", self.ps1_text)
        self.assertIn("Get-ExtractedInventory -RootDir $upstreamExtractDir -SourceContainerName $upstreamContainerName", self.ps1_text)
        self.assertIn("Get-ExtractedInventory -RootDir $signedExtractDir -SourceContainerName $signedContainerName", self.ps1_text)
        self.assertIn("ignored_msi_containers", self.ps1_text)

    def test_strict_record_csv_and_diff_functions_present(self) -> None:
        self.assertIn("function Split-CsvRecordLine", self.ps1_text)
        self.assertIn("function Read-DistInfoRecordCsv", self.ps1_text)
        self.assertIn("function Compare-DistInfoRecord", self.ps1_text)
        self.assertIn("^[A-Za-z0-9_-]+=[A-Za-z0-9_-]+$", self.ps1_text)
        self.assertIn("^\\d+$", self.ps1_text)
        self.assertIn("[System.StringComparer]::Ordinal", self.ps1_text)

    def test_whitelist_invariants_and_no_extra_whitelists(self) -> None:
        # Strictly enforce §1c: ONLY dist-info/RECORD metadata-only diffs are allowed (no executable/launcher whitelists).
        classifications = re.findall(r'classification\s*=\s*"([^"]+)"', self.ps1_text)
        self.assertEqual(classifications, ["dist_info_record_metadata_only"])
        self.assertNotIn("signed_binary", self.ps1_text)
        self.assertNotIn("zip_timestamp_only", self.ps1_text)
        self.assertNotIn("Compare-ZipAppLauncher", self.ps1_text)
        self.assertNotIn("freefall-windows.exe", self.ps1_text)
        self.assertIn("(?i)(^|/)[^/]+\\.dist-info/RECORD$", self.ps1_text)

    def test_log_preview_40_plus_full_run_log_and_json_report_keys(self) -> None:
        self.assertIn("$previewLimit = 40", self.ps1_text)
        self.assertIn("Remaining $remaining changed RECORD line(s) (full run log):", self.ps1_text)
        self.assertIn("for ($idx = $previewLimit; $idx -lt $recordDiffs.Count; $idx++)", self.ps1_text)
        for key in (
            "ignored_msi_containers",
            "record_diffs",
            "record_diff_lines",
            "ignored_msi_containers_upstream",
            "ignored_msi_containers_signed",
        ):
            self.assertIn(key, self.ps1_text)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is not installed in this environment")
    def test_live_pwsh_functions_behavior(self) -> None:
        """Execute extracted PowerShell functions in pwsh against temporary fixtures."""
        funcs_ps = _extract_ps_functions(self.ps1_text)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root_dir = tmp_path / "extracted"
            (root_dir / "sub").mkdir(parents=True)
            (root_dir / "Freefall-windows-x64.msi").write_bytes(b"root-msi")
            (root_dir / "extra.msi").write_bytes(b"extra-root-msi")
            (root_dir / ".hidden-payload").write_text("hidden", encoding="utf-8")
            (root_dir / "sub" / "nested.msi").write_bytes(b"nested-msi")
            (root_dir / "sub" / "keep.txt").write_text("hello", encoding="utf-8")

            rec_up = tmp_path / "up_RECORD"
            rec_sig_ok = tmp_path / "sig_ok_RECORD"
            rec_sig_added = tmp_path / "sig_added_RECORD"
            rec_bad_quote = tmp_path / "bad_quote_RECORD"
            rec_dup = tmp_path / "dup_RECORD"
            rec_empty = tmp_path / "empty_RECORD"

            rec_up.write_text(
                '"pkg/a,b.py",sha256=abc_1,10\n'
                '"pkg/quote""file.py",sha256=abc_2,20\n'
                'pkg/RECORD,,\n\n',
                encoding="utf-8",
            )
            rec_sig_ok.write_text(
                '"pkg/a,b.py",sha256=xyz_1,11\n'
                '"pkg/quote""file.py",sha256=abc_2,20\n'
                'pkg/RECORD,,\n',
                encoding="utf-8",
            )
            rec_sig_added.write_text(
                '"pkg/a,b.py",sha256=xyz_1,11\n'
                '"pkg/quote""file.py",sha256=abc_2,20\n'
                'pkg/extra.py,sha256=eee,5\n'
                'pkg/RECORD,,\n',
                encoding="utf-8",
            )
            rec_bad_quote.write_text('"unclosed,sha256=abc,1\n', encoding="utf-8")
            rec_dup.write_text("a.py,sha256=a,1\na.py,sha256=b,2\n", encoding="utf-8")
            rec_empty.write_text("\n\n", encoding="utf-8")

            driver = tmp_path / "driver.ps1"
            driver.write_text(
                funcs_ps
                + f"""
$inv = Get-ExtractedInventory -RootDir {json.dumps(str(root_dir))} -SourceContainerName 'Freefall-windows-x64.msi'
$cmpOk = Compare-DistInfoRecord -RelPath 'Lib/site-packages/pkg.dist-info/RECORD' -UpstreamPath {json.dumps(str(rec_up))} -SignedPath {json.dumps(str(rec_sig_ok))}
$cmpAdded = Compare-DistInfoRecord -RelPath 'Lib/site-packages/pkg.dist-info/RECORD' -UpstreamPath {json.dumps(str(rec_up))} -SignedPath {json.dumps(str(rec_sig_added))}
$badQuote = Read-DistInfoRecordCsv -FilePath {json.dumps(str(rec_bad_quote))}
$dup = Read-DistInfoRecordCsv -FilePath {json.dumps(str(rec_dup))}
$empty = Read-DistInfoRecordCsv -FilePath {json.dumps(str(rec_empty))}
$trail = Split-CsvRecordLine -Line '"abc"def,1,2'
[ordered]@{{
    ignored = @($inv.ignored_msi_containers)
    files = @($inv.files.Keys)
    cmp_ok = $cmpOk
    cmp_added = $cmpAdded
    bad_quote_ok = $badQuote.ok
    dup_ok = $dup.ok
    empty_ok = $empty.ok
    trail_ok = $trail.ok
}} | ConvertTo-Json -Depth 6
""",
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["pwsh", "-NoProfile", "-File", str(driver)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["ignored"], ["Freefall-windows-x64.msi"])
            self.assertEqual(sorted(out["files"]), [".hidden-payload", "extra.msi", "sub/keep.txt", "sub/nested.msi"])
            self.assertTrue(out["cmp_ok"]["allowed"])
            self.assertEqual(len(out["cmp_ok"]["changed_entries"]), 1)
            self.assertEqual(out["cmp_ok"]["changed_entries"][0]["path"], "pkg/a,b.py")
            self.assertFalse(out["cmp_added"]["allowed"])
            self.assertFalse(out["bad_quote_ok"])
            self.assertFalse(out["dup_ok"])
            self.assertFalse(out["empty_ok"])
            self.assertFalse(out["trail_ok"])


class TestWorkflowMirrorWiring(unittest.TestCase):
    """Verify workflow passes -MirrorJson and propagates out/msi-compare.json."""

    def test_workflow_contains_mirror_json_and_hygiene_and_artifact_entries(self) -> None:
        wf = (REPO_ROOT / ".github/workflows/build-signed-msi.yml").read_text(encoding="utf-8")
        self.assertIn("-OutJson out/content-diff.json", wf)
        self.assertIn("-MirrorJson out/msi-compare.json", wf)
        self.assertIn("--extra-file out/msi-compare.json", wf)
        self.assertGreaterEqual(wf.count("out/msi-compare.json"), 4)


class TestRenderEvidenceBundle(unittest.TestCase):
    """Unit and end-to-end tests for scripts/render_evidence_bundle.py."""

    def test_review_verdicts_handles_list_and_dict_shapes(self) -> None:
        real_reviews = _make_valid_reviews()
        verdicts = render_evidence_bundle.review_verdicts(real_reviews)
        self.assertEqual(
            verdicts,
            {
                "security-auditor": "CONDITIONAL",
                "code-reviewer": "CHANGES REQUIRED",
                "red-team-review": "NOT READY FOR UNQUALIFIED PUBLIC RELEASE",
            },
        )

        dict_shaped = {
            "reviews": {
                "security-auditor": {"verdict": "PASS"},
                "code-reviewer": "PASS",
            }
        }
        self.assertEqual(
            render_evidence_bundle.review_verdicts(dict_shaped),
            {
                "security-auditor": "PASS",
                "code-reviewer": "PASS",
                "red-team-review": "unknown",
            },
        )
        self.assertEqual(
            render_evidence_bundle.review_verdicts(None),
            {
                "security-auditor": "unknown",
                "code-reviewer": "unknown",
                "red-team-review": "unknown",
            },
        )

    def test_end_to_end_bundle_generation_with_real_reviews(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest = _write_json(tmp_path / "manifest.json", {"version": "0.6.0", "upstream": {"tag": "v0.6.0"}})
            upstream_manifest = _write_json(
                tmp_path / "upstream.json",
                {"upstream": {"sha256": "b" * 64}, "repo": "Freefall"},
            )
            win_verify = _write_json(
                tmp_path / "windows-verify.json",
                {
                    "signatures": {"msi": {"valid": True}, "client_exe": {"valid": True}},
                    "defender_scan": {"status": "clean"},
                },
            )
            diff = _write_json(tmp_path / "diff.json", {"status": "PASS", "counts": {"record_diff_lines": 2}})
            clamav = _write_json(tmp_path / "clamav.json", {"scan": {"status": "clean"}})
            vt = _write_json(tmp_path / "vt.json", {"status": "not_available", "reason": "VT_API_KEY not configured"})
            hygiene = _write_json(tmp_path / "hygiene.json", {"status": "PASS"})
            release_check = _write_json(
                tmp_path / "release-check.json",
                {
                    "tag": "v0.6.0-signed",
                    "msi_url": "https://example.invalid/Freefall-windows-x64.msi",
                    "msi_filename": "Freefall-windows-x64.msi",
                    "msi_size_bytes": 1234,
                    "msi_sha256": "c" * 64,
                    "downloaded_sha256": "c" * 64,
                    "msi_verified": True,
                    "sha256_match": True,
                },
            )
            asset_b = tmp_path / "zeta.cer"
            asset_a = tmp_path / "alpha.msi"
            asset_ignored = tmp_path / "SHA256SUMS.txt"
            asset_b.write_bytes(b"cer-bytes")
            asset_a.write_bytes(b"msi-bytes")
            asset_ignored.write_text("should-be-ignored\n", encoding="utf-8")

            out_evidence = tmp_path / "out/evidence.json"
            out_bundle = tmp_path / "out/evidence-bundle.json"
            out_sums = tmp_path / "out/SHA256SUMS.txt"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "render_evidence_bundle.py"),
                    "--manifest",
                    str(manifest),
                    "--upstream-manifest",
                    str(upstream_manifest),
                    "--reviews",
                    str(REPO_ROOT / "data/reviews.json"),
                    "--windows-verify",
                    str(win_verify),
                    "--diff",
                    str(diff),
                    "--clamav",
                    str(clamav),
                    "--vt",
                    str(vt),
                    "--hygiene",
                    str(hygiene),
                    "--release-check",
                    str(release_check),
                    "--asset",
                    str(asset_b),
                    "--asset",
                    str(asset_a),
                    "--asset",
                    str(asset_ignored),
                    "--out-evidence",
                    str(out_evidence),
                    "--out-bundle",
                    str(out_bundle),
                    "--out-sums",
                    str(out_sums),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

            evidence = json.loads(out_evidence.read_text(encoding="utf-8"))
            bundle = json.loads(out_bundle.read_text(encoding="utf-8"))
            self.assertEqual(bundle["evidence"], evidence)
            self.assertEqual(
                evidence["reviews"],
                {
                    "security-auditor": "CONDITIONAL",
                    "code-reviewer": "CHANGES REQUIRED",
                    "red-team-review": "NOT READY FOR UNQUALIFIED PUBLIC RELEASE",
                },
            )
            self.assertEqual(evidence["msi_release_status"], "published")
            self.assertEqual(evidence["signatures"]["msi"]["valid"], True)
            self.assertEqual(len(evidence["scans"]), 3)
            self.assertEqual(
                evidence["certificate"]["public_cer_path"],
                "public-cert/Freefall-v0.6.0-SelfSigned.cer",
            )

            expected_a = hashlib.sha256(b"msi-bytes").hexdigest()
            expected_b = hashlib.sha256(b"cer-bytes").hexdigest()
            self.assertEqual(
                out_sums.read_text(encoding="utf-8"),
                f"{expected_a}  alpha.msi\n{expected_b}  zeta.cer\n",
            )


class TestAcceptanceGate(unittest.TestCase):
    """Pass and fail-closed tests for scripts/acceptance_gate.py."""

    def _run_gate_strict_in_process(self, root: Path, *, http_status: int = 200, content_length: int = 25 * 1024 * 1024) -> tuple[int, dict]:
        mock_resp = mock.MagicMock()
        mock_resp.status = http_status
        mock_resp.headers = {"Content-Length": str(content_length)}
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.__exit__.return_value = False

        stdout_buf = io.StringIO()
        with (
            mock.patch("urllib.request.urlopen", return_value=mock_resp),
            mock.patch("time.sleep", return_value=None),
            mock.patch.object(sys, "argv", ["acceptance_gate.py", "--root", str(root), "--strict"]),
            contextlib.redirect_stdout(stdout_buf),
        ):
            rc = acceptance_gate.main()
        return rc, json.loads(stdout_buf.getvalue())

    def test_pre_release_passes_on_repo_root(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "acceptance_gate.py"), "--root", str(REPO_ROOT), "--pre-release"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], "PASS")

    def test_strict_passes_with_clean_vt_and_with_not_available_reason(self) -> None:
        for vt_scan in (
            {"name": "VirusTotal", "scanner": "VirusTotal", "status": "no_threats_found"},
            {"name": "VirusTotal", "scanner": "VirusTotal", "status": "not_available", "reason": "API key absent"},
        ):
            with self.subTest(vt_scan=vt_scan):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _make_minimal_strict_repo(root, vt_scan=vt_scan)
                    rc, report = self._run_gate_strict_in_process(root)
                    self.assertEqual(rc, 0, msg=report)
                    self.assertEqual(report["status"], "PASS")

    def test_strict_fails_closed_on_vt_malicious_or_missing_reason(self) -> None:
        for bad_vt in (
            {"name": "VirusTotal", "scanner": "VirusTotal", "status": "malicious"},
            {"name": "VirusTotal", "scanner": "VirusTotal", "status": "suspicious"},
            {"name": "VirusTotal", "scanner": "VirusTotal", "status": "fail"},
            {"name": "VirusTotal", "scanner": "VirusTotal", "status": "not_available", "reason": "   "},
            {"name": "VirusTotal", "scanner": "VirusTotal", "status": "not_available"},
        ):
            with self.subTest(bad_vt=bad_vt):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _make_minimal_strict_repo(root, vt_scan=bad_vt)
                    rc, report = self._run_gate_strict_in_process(root)
                    self.assertEqual(rc, 1)
                    vt_check = next(c for c in report["checks"] if c["check"] == "scan:virustotal")
                    self.assertEqual(vt_check["status"], "FAIL")

    def test_strict_fails_closed_on_invalid_reviews(self) -> None:
        # 1. Missing one of the 3 reviewers
        missing_reviewer = _make_valid_reviews()
        missing_reviewer["reviews"] = missing_reviewer["reviews"][:2]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_minimal_strict_repo(root, reviews=missing_reviewer)
            rc, report = self._run_gate_strict_in_process(root)
            self.assertEqual(rc, 1)
            red = next(c for c in report["checks"] if c["check"] == "review:red-team-review")
            self.assertEqual(red["status"], "FAIL")

        # 2. Disallowed verdict
        for bad_verdict in ("", "unknown", "missing", "fail", "error"):
            with self.subTest(bad_verdict=bad_verdict):
                bad_reviews = _make_valid_reviews()
                bad_reviews["reviews"][0]["verdict"] = bad_verdict
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _make_minimal_strict_repo(root, reviews=bad_reviews)
                    rc, report = self._run_gate_strict_in_process(root)
                    self.assertEqual(rc, 1)
                    sec = next(c for c in report["checks"] if c["check"] == "review:security-auditor")
                    self.assertEqual(sec["status"], "FAIL")

        # 3. Fewer than 6 categories
        few_cats = _make_valid_reviews()
        few_cats["reviews"][1]["categories"] = few_cats["reviews"][1]["categories"][:5]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_minimal_strict_repo(root, reviews=few_cats)
            rc, report = self._run_gate_strict_in_process(root)
            self.assertEqual(rc, 1)
            code_rev = next(c for c in report["checks"] if c["check"] == "review:code-reviewer")
            self.assertEqual(code_rev["status"], "FAIL")

    def test_strict_fails_closed_on_sha_sig_diff_or_live_msi(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_minimal_strict_repo(root)
            ev_path = root / "data/evidence.json"
            ev = json.loads(ev_path.read_text(encoding="utf-8"))
            ev["release"]["sha256_match"] = False
            ev["signatures"]["client_exe"] = {"valid": False, "status": "Invalid"}
            ev["diff"]["status"] = "FAIL"
            _write_json(ev_path, ev)

            rc, report = self._run_gate_strict_in_process(root, http_status=404, content_length=0)
            self.assertEqual(rc, 1)
            by_name = {c["check"]: c["status"] for c in report["checks"]}
            self.assertEqual(by_name["live_release_msi"], "FAIL")
            self.assertEqual(by_name["release_sha256"], "FAIL")
            self.assertEqual(by_name["authenticode"], "FAIL")
            self.assertEqual(by_name["content_diff"], "FAIL")


class TestValidateInputsAndSecretHygiene(unittest.TestCase):
    """Tests for scripts/validate_inputs.py and scripts/check_secret_hygiene.py."""

    def test_validate_inputs_passes_on_repo_root(self) -> None:
        report = validate_inputs.validate_inputs(REPO_ROOT)
        self.assertEqual(report["status"], "PASS", msg=report)

    def test_validate_inputs_fails_when_workflow_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_minimal_strict_repo(root)
            (root / ".github/workflows/build-signed-msi.yml").unlink()
            report = validate_inputs.validate_inputs(root)
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["checks"]["required_files"]["status"], "FAIL")
            self.assertEqual(report["checks"]["workflow_action_pins"]["status"], "FAIL")

    def test_validate_inputs_fails_on_pin_drift_and_bad_digest_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_minimal_strict_repo(root)

            # Corrupt workflow pin
            wf_path = root / ".github/workflows/build-signed-msi.yml"
            wf_text = wf_path.read_text(encoding="utf-8")
            wf_path.write_text(
                wf_text.replace(
                    validate_inputs.ACTION_PINS["actions/checkout"],
                    "0" * 40,
                    1,
                ),
                encoding="utf-8",
            )

            # Corrupt upstream digest shape
            up_path = root / "data/upstream-manifest.json"
            up_data = json.loads(up_path.read_text(encoding="utf-8"))
            up_data["sha256"] = "not-a-sha256"
            _write_json(up_path, up_data)

            # Add symlink inside temp repo
            (root / "bad-link").symlink_to(root / "data/reviews.json")

            report = validate_inputs.validate_inputs(root)
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["checks"]["workflow_action_pins"]["status"], "FAIL")
            self.assertEqual(report["checks"]["manifest_digest_shape"]["status"], "FAIL")
            self.assertEqual(report["checks"]["symlinks"]["status"], "FAIL")

    def test_check_secret_hygiene_passes_on_repo_root(self) -> None:
        report = check_secret_hygiene.run_hygiene_check(REPO_ROOT, [])
        self.assertEqual(report["status"], "PASS", msg=report)

    def test_check_secret_hygiene_catches_secrets_and_extra_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.txt").write_text("hello world\n", encoding="utf-8")
            (root / "signing.pfx").write_bytes(b"\x00\x01")
            (root / "leak.txt").write_text(
                "-----BEGIN " + "RSA PRIVATE KEY-----\n"
                "token=ghp_" + ("a" * 36) + "\n"
                "aws=AKIA" + ("1" * 16) + "\n",
                encoding="utf-8",
            )
            extra = root / "out/msi-compare.json"
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_text('{"leaked": "github_pat_' + ("b" * 24) + '"}\n', encoding="utf-8")

            report = check_secret_hygiene.run_hygiene_check(root, [Path("out/msi-compare.json")])
            self.assertEqual(report["status"], "FAIL")
            rules = {f["rule"] for f in report["findings"]}
            self.assertIn("forbidden_secret_file", rules)
            self.assertIn("private_key_pem", rules)
            self.assertIn("github_classic_token", rules)
            self.assertIn("aws_access_key_id", rules)
            self.assertIn("github_fine_grained_token", rules)


if __name__ == "__main__":
    unittest.main(verbosity=2)
