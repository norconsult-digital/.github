import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile

import verifier


IDENTITY = {
    "repository": "norconsult-digital/platform",
    "pr_number": 42,
    "head_sha": "a" * 40,
    "base_sha": "b" * 40,
    "merge_sha": "c" * 40,
    "run_id": "123",
    "run_attempt": "2",
    "root": "terraform/example",
}


def result(**changes):
    return dict(IDENTITY, schema_version=1, refreshed=True, exit_code=0, **changes)


def archive(data, name="result.json"):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as zipped:
        zipped.writestr(name, data)
    return output.getvalue()


def artifact(value=None):
    data = json.dumps(result() if value is None else value).encode()
    return verifier.artifact_name(IDENTITY["root"]), archive(data)


class EvidenceTests(unittest.TestCase):
    def test_valid_result_and_complete_coverage(self):
        verifier.validate_artifacts([artifact()], {IDENTITY["root"]: IDENTITY})
        self.assertEqual(
            verifier.artifact_name(IDENTITY["root"]),
            "terraform-plan-result-" + hashlib.sha256(IDENTITY["root"].encode()).hexdigest(),
        )

    def test_identity_mismatches_and_rerun(self):
        for field in IDENTITY:
            with self.subTest(field=field):
                value = result()
                value[field] = 43 if field == "pr_number" else "unexpected"
                with self.assertRaises(verifier.Rejected):
                    verifier.validate_result(value, IDENTITY)
        value = result()
        value["run_attempt"] = "1"
        with self.assertRaises(verifier.Rejected):
            verifier.validate_result(value, IDENTITY)

    def test_result_must_be_refreshed_integer_zero(self):
        for field, value in (("exit_code", 2), ("exit_code", 1), ("exit_code", False),
                             ("exit_code", "0"), ("refreshed", False), ("refreshed", 1)):
            with self.subTest(field=field, value=value):
                candidate = result()
                candidate[field] = value
                with self.assertRaises(verifier.Rejected):
                    verifier.validate_result(candidate, IDENTITY)

    def test_wrong_schema_and_fields(self):
        for change in ({"schema_version": 2}, {"schema_version": True}, {"extra": 1}):
            candidate = result()
            candidate.update(change)
            with self.subTest(change=change), self.assertRaises(verifier.Rejected):
                verifier.validate_result(candidate, IDENTITY)
        candidate = result()
        del candidate["merge_sha"]
        with self.assertRaises(verifier.Rejected):
            verifier.validate_result(candidate, IDENTITY)

    def test_expected_identity_must_be_independently_well_formed(self):
        for field, value in (("repository", "another/repo"), ("pr_number", True),
                             ("head_sha", "A" * 40), ("base_sha", ""),
                             ("merge_sha", "c" * 39), ("run_id", "0"),
                             ("run_attempt", "01"), ("root", "../other")):
            candidate = dict(IDENTITY, **{field: value})
            with self.subTest(field=field), self.assertRaises(verifier.Rejected):
                verifier.validate_result(result(), candidate)

    def test_coverage_rejects_missing_duplicate_wrong_and_unknown(self):
        one = artifact()
        other = ("terraform-plan-result-" + "0" * 64, one[1])
        for artifacts in ([], [one, one], [other], [one, other]):
            with self.subTest(count=len(artifacts)), self.assertRaises(verifier.Rejected):
                verifier.validate_artifacts(artifacts, {IDENTITY["root"]: IDENTITY})
        with self.assertRaises(verifier.Rejected):
            verifier.validate_artifacts([one], {})
        with self.assertRaises(verifier.Rejected):
            verifier.validate_artifacts([one], {IDENTITY["root"]: dict(IDENTITY, root="elsewhere")})

    def test_multiple_roots_require_each_result(self):
        second = dict(IDENTITY, root="terraform/second")
        second_result = dict(result(), root=second["root"])
        second_artifact = (verifier.artifact_name(second["root"]),
                           archive(json.dumps(second_result).encode()))
        expected = {IDENTITY["root"]: IDENTITY, second["root"]: second}
        verifier.validate_artifacts([artifact(), second_artifact], expected)
        with self.assertRaises(verifier.Rejected):
            verifier.validate_artifacts([artifact()], expected)

    def test_invalid_roots(self):
        for root in ("", "/root", "../root", "root/..", "root/./a", "root//a",
                     "root/", ".hidden", 1):
            with self.subTest(root=root), self.assertRaises(verifier.Rejected):
                verifier.artifact_name(root)
        verifier.artifact_name(".")

    def test_archive_boundaries_and_extra_entries(self):
        for data in (b"not a zip", b"x" * (verifier.MAX_ARCHIVE_BYTES + 1),
                     archive(b"x" * (verifier.MAX_RESULT_BYTES + 1)),
                     archive(b"{}", "../result.json"), archive(b"{}", "result.json/")):
            with self.subTest(length=len(data)), self.assertRaises(verifier.Rejected):
                verifier.read_result(data)
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as zipped:
            zipped.writestr("result.json", "{}")
            zipped.writestr("extra", "{}")
        with self.assertRaises(verifier.Rejected):
            verifier.read_result(output.getvalue())

    def test_duplicate_json_keys_and_invalid_json(self):
        for data in (b'{"exit_code":0,"exit_code":2}', b'{"a":{"x":1,"x":2}}',
                     b"[]", b"{", b"\xff"):
            with self.subTest(data=data), self.assertRaises(verifier.Rejected):
                verifier.read_result(archive(data))

    def test_symlink_member_rejected(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as zipped:
            info = zipfile.ZipInfo("result.json")
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            zipped.writestr(info, "{}")
        with self.assertRaises(verifier.Rejected):
            verifier.read_result(output.getvalue())

    def test_workflow_entrypoint_is_always_ineligible(self):
        script = Path(verifier.__file__)
        for event in ("pull_request_target", "merge_group", "push"):
            env = dict(os.environ, GITHUB_EVENT_NAME=event)
            completed = subprocess.run([sys.executable, "-B", str(script)], env=env,
                                       capture_output=True, text=True, check=False)
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("producer isolation", completed.stderr)

    def test_workflow_checks_source_before_checkout(self):
        workflow = (Path(__file__).resolve().parents[2] /
                    ".github/workflows/automation-dependency-pr-verify.yml").read_text()
        source = workflow.split("          python3 - <<'PY'\n", 1)[1].split("          PY\n", 1)[0]
        code = textwrap.dedent(source)
        valid = {"workflow_repository": "norconsult-digital/.github",
                 "workflow_file_path": ".github/workflows/automation-dependency-pr-verify.yml",
                 "workflow_sha": "a" * 40}
        cases = [valid, {}, dict(valid, workflow_repository="other/repo"),
                 dict(valid, workflow_file_path=".github/workflows/other.yml"),
                 dict(valid, workflow_sha="main"), dict(valid, workflow_sha=None)]
        for context in cases:
            with self.subTest(context=context), tempfile.TemporaryDirectory() as temp:
                output = Path(temp) / "output"
                env = dict(os.environ, JOB_CONTEXT=json.dumps(context), GITHUB_OUTPUT=str(output))
                completed = subprocess.run([sys.executable, "-B", "-c", code], env=env,
                                           capture_output=True, text=True, check=False)
                self.assertEqual(completed.returncode == 0, context == valid)
                if context == valid:
                    self.assertEqual(output.read_text(), "sha=" + "a" * 40 + "\n")


if __name__ == "__main__":
    unittest.main()
