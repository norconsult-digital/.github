"""Evidence checks and hard-disabled entrypoint for dependency PR verification.

These checks do not establish artifact provenance or authorize a merge.
"""

import hashlib
import io
import json
import os
import re
import stat
import sys
import time
import zipfile
import zlib

MAX_ARCHIVE_BYTES = 65536
MAX_RESULT_BYTES = 16384
DEPLOYMENT_READY = False
SHA = re.compile(r"[0-9a-f]{40}")
ROOT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*")
FIELDS = {
    "schema_version": int,
    "repository": str,
    "pr_number": int,
    "head_sha": str,
    "base_sha": str,
    "merge_sha": str,
    "run_id": str,
    "run_attempt": str,
    "root": str,
    "refreshed": bool,
    "exit_code": int,
}


class Rejected(ValueError):
    """Evidence is malformed or does not match the independently expected run."""


def require(condition, message):
    if not condition:
        raise Rejected(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def artifact_name(root):
    require(type(root) is str and (root == "." or ROOT.fullmatch(root)), "invalid root")
    return "terraform-plan-result-" + hashlib.sha256(root.encode("utf-8")).hexdigest()


def read_result(archive):
    require(type(archive) is bytes and len(archive) <= MAX_ARCHIVE_BYTES, "invalid archive size")
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            entries = zipped.infolist()
            require(len(entries) == 1 and entries[0].filename == "result.json", "invalid archive contents")
            item = entries[0]
            mode = (item.external_attr >> 16) & 0xFFFF
            require(not item.is_dir() and not (item.flag_bits & 1), "invalid archive member")
            require(stat.S_IFMT(mode) in (0, stat.S_IFREG), "invalid archive member type")
            require(item.file_size <= MAX_RESULT_BYTES, "result too large")
            with zipped.open(item) as source:
                data = source.read(MAX_RESULT_BYTES + 1)
            require(len(data) <= MAX_RESULT_BYTES, "result too large")
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (zipfile.BadZipFile, UnicodeDecodeError, json.JSONDecodeError,
            RuntimeError, EOFError, NotImplementedError, zlib.error, OSError) as exc:
        raise Rejected("invalid result archive") from exc
    require(type(value) is dict, "result is not an object")
    return value


def validate_result(result, expected):
    require(type(result) is dict and set(result) == set(FIELDS), "unexpected result fields")
    for name, kind in FIELDS.items():
        require(type(result[name]) is kind, "invalid result type: " + name)
    require(result["schema_version"] == 1, "unsupported schema")
    require(result["refreshed"] is True and result["exit_code"] == 0,
            "plan is not a refreshed no-op")
    identity = ("repository", "pr_number", "head_sha", "base_sha", "merge_sha",
                "run_id", "run_attempt", "root")
    require(type(expected) is dict and set(expected) == set(identity), "invalid expected identity")
    require(expected["repository"] == "norconsult-digital/platform", "unexpected repository")
    require(type(expected["pr_number"]) is int and expected["pr_number"] > 0, "invalid PR number")
    for field in ("head_sha", "base_sha", "merge_sha"):
        require(type(expected[field]) is str and SHA.fullmatch(expected[field]), "invalid " + field)
    for field in ("run_id", "run_attempt"):
        require(type(expected[field]) is str and re.fullmatch(r"[1-9][0-9]*", expected[field]),
                "invalid " + field)
    artifact_name(expected["root"])
    for field in identity:
        require(result[field] == expected[field], "result mismatch: " + field)


def validate_artifacts(artifacts, expected_by_root):
    """Check exact coverage; caller must independently verify every expected identity."""
    require(type(expected_by_root) is dict and expected_by_root, "no expected roots")
    require(type(artifacts) is list, "invalid artifact list")
    expected_names = {artifact_name(root): root for root in expected_by_root}
    require(len(expected_names) == len(expected_by_root), "duplicate expected artifact")
    seen = set()
    for item in artifacts:
        require(type(item) is tuple and len(item) == 2, "invalid artifact")
        name, archive = item
        require(type(name) is str and name in expected_names and name not in seen,
                "unexpected or duplicate artifact")
        root = expected_names[name]
        require(type(expected_by_root[root]) is dict and expected_by_root[root].get("root") == root,
                "expected root mismatch")
        validate_result(read_result(archive), expected_by_root[root])
        seen.add(name)
    require(seen == set(expected_names), "missing artifacts")


def main():
    if not DEPLOYMENT_READY:
        print(
            "Dependency PR verification is ineligible: producer isolation and reviewed "
            "trusted policy have not been established.",
            file=sys.stderr,
        )
        return 1

    # There is intentionally no configured bot, repository ID, producer or root policy.
    # A future change must review and replace both this policy and the readiness gate.
    from live import GitHub, MAX_RESPONSE_BYTES, REPOSITORY, WAIT_SECONDS, evaluate

    try:
        require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY, "unexpected target repository")
        with open(os.environ["GITHUB_EVENT_PATH"], "rb") as source:
            data = source.read(MAX_RESPONSE_BYTES + 1)
        require(len(data) <= MAX_RESPONSE_BYTES, "event too large")
        event = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
        deadline = time.monotonic() + WAIT_SECONDS
        client = GitHub(os.environ.get("GH_TOKEN"), deadline)
        evaluate(client, {}, os.environ.get("GITHUB_EVENT_NAME"), event["pull_request"], deadline)
    except (Rejected, KeyError, TypeError, ValueError, OSError) as exc:
        print("Dependency PR verification blocked: " + str(exc), file=sys.stderr)
        return 1
    print("Dependency PR candidate evidence matched.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
