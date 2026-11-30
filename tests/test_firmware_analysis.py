"""Shared firmware analysis contracts; synthetic input and mocked extraction only."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from firmware_analysis.service import analyze
from tools.base import ToolResult


class FirmwareAnalysisTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.source = self.base / "firmware.bin"
        self.source.write_bytes(b"synthetic firmware fixture")

    def fake_extraction(self, source, destination):
        root = destination / "filesystem"
        (root / "bin").mkdir(parents=True)
        (root / "etc").mkdir()
        return [ToolResult(command=["mock-unpacker", "-d", str(destination), str(source)], return_code=0)]

    def test_default_inspection_does_not_extract_or_write_files(self):
        before = set(self.base.iterdir())
        with patch("firmware_analysis.service.extract_firmware") as extract:
            result = analyze(self.source)
        extract.assert_not_called()
        self.assertEqual(result.state, "INSPECTED")
        self.assertEqual(result.sha256, hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertEqual(result.observation["format"], "opaque")
        self.assertIsNone(result.extraction_directory)
        self.assertEqual(set(self.base.iterdir()), before)
        self.assertEqual(json.loads(json.dumps(result.to_dict()))["schema_version"], 1)

    def test_explicit_extraction_returns_artifacts_and_tool_evidence(self):
        destination = self.base / "analysis"
        with patch("firmware_analysis.service.extract_firmware", side_effect=self.fake_extraction):
            result = analyze(self.source, destination)
        self.assertEqual(result.state, "EXTRACTED")
        self.assertEqual(result.rootfs_candidates, [str(destination / "extracted/filesystem")])
        self.assertEqual(result.tool_results[0]["return_code"], 0)
        self.assertEqual(result.source, str(self.source))

    def test_no_rootfs_keeps_failed_tool_diagnostics_for_review(self):
        failed = ToolResult(command=["missing-unpacker"], return_code=None,
                            error="unable to execute tool: not found")
        with patch("firmware_analysis.service.extract_firmware", return_value=[failed]):
            result = analyze(self.source, self.base / "analysis")
        self.assertEqual(result.state, "NEEDS_REVIEW")
        self.assertEqual(result.rootfs_candidates, [])
        self.assertIn("not found", result.tool_results[0]["error"])

    def test_extraction_exception_is_structured_failure(self):
        with patch("firmware_analysis.service.extract_firmware", side_effect=OSError("disk full")):
            result = analyze(self.source, self.base / "analysis")
        self.assertEqual(result.state, "FAILED")
        self.assertIn("disk full", result.errors[0])
        self.assertEqual(result.extraction_directory, str(self.base / "analysis"))

    def test_partial_rootfs_is_not_confirmed_by_unrelated_success(self):
        def partial(source, destination):
            self.fake_extraction(source, destination)
            return [ToolResult(command=["binwalk", "-C", str(destination / "binwalk")], return_code=0),
                    ToolResult(command=["unsquashfs", "-d", str(destination)], return_code=2)]
        with patch("firmware_analysis.service.extract_firmware", side_effect=partial):
            result = analyze(self.source, self.base / "partial")
        self.assertTrue(result.rootfs_candidates)
        self.assertEqual(result.state, "NEEDS_REVIEW")

    def test_directory_rejects_extraction_destination(self):
        destination = self.base / "unused"
        result = analyze(self.base, destination)
        self.assertEqual(result.state, "FAILED")
        self.assertFalse(destination.exists())

    def test_existing_destination_is_not_reused_or_modified(self):
        destination = self.base / "existing"
        destination.mkdir()
        sentinel = destination / "keep"
        sentinel.write_bytes(b"keep original evidence")
        with patch("firmware_analysis.service.extract_firmware") as extract:
            result = analyze(self.source, destination)
        extract.assert_not_called()
        self.assertEqual(result.state, "FAILED")
        self.assertEqual(sentinel.read_bytes(), b"keep original evidence")

    def test_missing_input_is_structured_failure(self):
        result = analyze(self.base / "missing")
        self.assertEqual(result.state, "FAILED")
        self.assertTrue(result.errors)

    def test_directory_input_discovers_rootfs_without_extracting(self):
        root = self.base / "rootfs"
        (root / "bin").mkdir(parents=True)
        (root / "lib").mkdir()
        with patch("firmware_analysis.service.extract_firmware") as extract:
            result = analyze(root)
        extract.assert_not_called()
        self.assertEqual(result.observation["format"], "directory")
        self.assertEqual(result.rootfs_candidates, [str(root)])
        self.assertIsNone(result.sha256)

    def test_transform_requires_explicit_destination_and_file_input(self):
        transform = Mock(name="provider")
        for source, destination in ((self.source, None), (self.base, self.base / "output")):
            with self.subTest(source=source):
                result = analyze(source, destination, transform)
                self.assertEqual(result.state, "FAILED")
        transform.transform.assert_not_called()

    def test_transform_preserves_source_identity_and_records_derived_artifact(self):
        original = self.source.read_bytes()
        provider = Mock()
        provider.name = "synthetic-copy"

        def transform(source, destination):
            artifact = destination / "decoded.bin"
            artifact.write_bytes(b"synthetic decoded content")
            return artifact

        provider.transform.side_effect = transform
        with patch("firmware_analysis.service.extract_firmware", side_effect=self.fake_extraction) as extract:
            result = analyze(self.source, self.base / "analysis", provider)
        self.assertEqual(result.state, "EXTRACTED")
        self.assertEqual(self.source.read_bytes(), original)
        derived = Path(result.transformations[0]["output"])
        self.assertEqual(extract.call_args.args[0], derived)
        self.assertEqual(result.transformations[0]["sha256"], hashlib.sha256(derived.read_bytes()).hexdigest())
        self.assertEqual(result.sha256, hashlib.sha256(original).hexdigest())

    def test_transform_rejects_outside_symlink_directory_and_multiple_outputs(self):
        def symlink_output(source, destination):
            link = destination / "escape.bin"
            link.symlink_to(source)
            return link

        variants = {
            "outside": lambda source, destination: source,
            "symlink": symlink_output,
            "directory": lambda source, destination: destination,
            "multiple": lambda source, destination: [source, source],
        }
        for name, operation in variants.items():
            with self.subTest(name=name):
                provider = Mock()
                provider.name = name
                provider.transform.side_effect = operation
                with patch("firmware_analysis.service.extract_firmware") as extract:
                    result = analyze(self.source, self.base / name, provider)
                self.assertEqual(result.state, "FAILED")
                self.assertTrue(result.errors)
                extract.assert_not_called()

    def test_firmware_entrypoint_does_not_import_audit_or_emulation(self):
        project = Path(__file__).resolve().parents[1]
        script = """
import importlib.abc, runpy, sys
class RejectRuntimeImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'agent', 'emulation', 'langgraph', 'langchain', 'openai'}:
            raise AssertionError('Unexpected runtime dependency: ' + fullname)
sys.meta_path.insert(0, RejectRuntimeImports())
sys.argv = ['main.py', 'firmware', sys.argv[1]]
runpy.run_path('main.py', run_name='__main__')
"""
        result = subprocess.run([sys.executable, "-c", script, str(self.source)],
                                cwd=project, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["state"], "INSPECTED")


if __name__ == "__main__":
    unittest.main()
