import base64
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import time
import urllib.error
import urllib.request
import unittest
from unittest.mock import patch

import live
import verifier
from test_verifier import IDENTITY, archive, result


ROOT = IDENTITY["root"]
LOCK = ROOT + "/.terraform.lock.hcl"
CALLER = ".github/workflows/plan.yml"
PRODUCER_SHA = "d" * 40
REPO_ID = 1234
BOT_ID = 5678
CALLER_DATA = b"reviewed caller fixture"


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def content(data):
    return {"type": "file", "encoding": "base64", "size": len(data),
            "sha": blob(data), "content": base64.b64encode(data).decode()}


def lock(version="1.2.3", hash_char="a", constraints=">= 1.0.0"):
    return (f'provider "registry.terraform.io/hashicorp/example" {{\n'
            f'  version = "{version}"\n  constraints = "{constraints}"\n'
            f'  hashes = ["zh:{hash_char * 64}",]\n}}\n').encode()


def listing(key, values):
    return {"total_count": len(values), key: values}


class FixtureGitHub(live.GitHub):
    def __init__(self):
        repository = {"id": REPO_ID, "full_name": live.REPOSITORY}
        self.pr = {
            "number": 42, "state": "open", "draft": False,
            "user": {"id": BOT_ID, "type": "Bot"},
            "base": {"repo": repository, "ref": "main", "sha": IDENTITY["base_sha"]},
            "head": {"repo": repository, "ref": "renovate/example", "sha": IDENTITY["head_sha"]},
            "mergeable": True, "merge_commit_sha": IDENTITY["merge_sha"], "labels": [],
            "changed_files": 1,
        }
        self.event_pr = copy.deepcopy(self.pr)
        self.policy = {
            "repository": live.REPOSITORY, "repository_id": REPO_ID, "bot_id": BOT_ID,
            "producer_sha": PRODUCER_SHA,
            "roots": {ROOT: {"workflow": CALLER, "caller_blob": blob(CALLER_DATA),
                             "plan_job": "deploy / terraform-plan"}},
            "locks": {LOCK: [ROOT]},
        }
        self.run = {
            "id": 123, "event": "pull_request", "path": CALLER,
            "head_sha": IDENTITY["head_sha"], "head_branch": "renovate/example",
            "repository": {"id": REPO_ID}, "head_repository": {"id": REPO_ID},
            "pull_requests": [{"number": 42}], "run_attempt": 2, "status": "completed",
            "conclusion": "success",
            "referenced_workflows": [{"path": live.PRODUCER_PATH + "@" + PRODUCER_SHA,
                                       "sha": PRODUCER_SHA}],
        }
        self.files = [{"filename": LOCK, "status": "modified"}]
        self.reviews = []
        self.jobs = [{"name": "deploy / terraform-plan", "status": "completed", "conclusion": "success"}]
        self.artifacts = [{"name": verifier.artifact_name(ROOT), "id": 1,
                           "expired": False, "size_in_bytes": 100}]
        self.archive = archive(json.dumps(result()).encode())
        self.extra_archives = {}
        self.before = content(lock())
        self.after = content(lock("1.2.4", "b"))
        self.caller = content(CALLER_DATA)
        self.pr_reads = 0
        self.run_reads = 0
        self.on_pr_read = None
        self.on_run_read = None
        self.calls = []

    def get(self, path, *, binary=False):
        self.calls.append(path)
        base = IDENTITY["base_sha"]
        head = IDENTITY["head_sha"]
        run_query = "/actions/workflows/plan.yml/runs?event=pull_request&head_sha=" + head
        pages = {
            "/pulls/42/files?per_page=100&page=1": self.files,
            "/pulls/42/reviews?per_page=100&page=1": self.reviews,
            run_query + "&per_page=100&page=1": listing("workflow_runs", [self.run]),
            "/actions/runs/123/attempts/2/jobs?per_page=100&page=1": listing("jobs", self.jobs),
            "/actions/runs/123/artifacts?per_page=100&page=1": listing("artifacts", self.artifacts),
        }
        if path == "/pulls/42":
            self.pr_reads += 1
            if self.on_pr_read:
                self.on_pr_read(self)
            return copy.deepcopy(self.pr)
        if path == "/actions/runs/123":
            self.run_reads += 1
            if self.on_run_read:
                self.on_run_read(self)
            return copy.deepcopy(self.run)
        values = {
            "/git/ref/heads/main": {"object": {"sha": base}},
            "/compare/" + base + "..." + head: {"behind_by": 0, "status": "ahead"},
            "/contents/" + LOCK + "?ref=" + base: self.before,
            "/contents/" + LOCK + "?ref=" + head: self.after,
            "/contents/" + CALLER + "?ref=" + base: self.caller,
            "/contents/" + CALLER + "?ref=" + head: self.caller,
            "/actions/artifacts/1/zip": self.archive,
        }
        if path in pages:
            return copy.deepcopy(pages[path])
        if path in values:
            return copy.deepcopy(values[path])
        if path in self.extra_archives:
            return self.extra_archives[path]
        raise verifier.Rejected("unexpected fixture request: " + path)

    def evaluate(self, event="pull_request_target", deadline=None):
        return live.evaluate(self, self.policy, event, self.event_pr,
                             time.monotonic() + 1 if deadline is None else deadline)


class LiveEvaluatorTests(unittest.TestCase):
    def test_complete_candidate_and_api_acquisition(self):
        client = FixtureGitHub()
        self.assertEqual(client.evaluate(), {
            ROOT: (123, 2, 1, hashlib.sha256(client.archive).hexdigest())
        })
        self.assertEqual(client.pr_reads, 2)
        self.assertEqual(client.run_reads, 2)
        self.assertIn("/actions/artifacts/1/zip", client.calls)

    def test_actor_event_repository_and_pr_state_fail_closed(self):
        cases = [
            lambda c: c.pr["user"].update(id=999),
            lambda c: c.pr["user"].update(type="User"),
            lambda c: c.pr["head"]["repo"].update(id=999),
            lambda c: c.pr["base"].update(ref="other"),
            lambda c: c.pr.update(state="closed"),
            lambda c: c.pr.update(draft=True),
            lambda c: c.pr.update(mergeable=None),
            lambda c: c.pr.update(labels=[{"name": "hold"}]),
            lambda c: c.reviews.append({"state": "CHANGES_REQUESTED"}),
        ]
        for mutate in cases:
            client = FixtureGitHub()
            mutate(client)
            with self.subTest(mutate=mutate), self.assertRaises((verifier.Rejected, KeyError)):
                client.evaluate()
        with self.assertRaises(verifier.Rejected):
            FixtureGitHub().evaluate(event="merge_group")

    def test_unsupported_diff_and_classifier(self):
        cases = [
            lambda c: c.files.append({"filename": "other.tf", "status": "modified"}),
            lambda c: c.files[0].update(status="renamed"),
            lambda c: c.pr.update(changed_files=2),
            lambda c: setattr(c, "after", content(lock("1.2.4", "a"))),
            lambda c: setattr(c, "after", content(lock("1.2.3", "b"))),
            lambda c: setattr(c, "after", content(lock("1.2.4", "b", ">= 2.0.0"))),
            lambda c: setattr(c, "after", content(lock("1.2.4", "b") + b"bad = true")),
            lambda c: setattr(c, "after", content(lock("1.2.4", "b") * 2)),
            lambda c: c.before.update(sha="0" * 40),
        ]
        for mutate in cases:
            client = FixtureGitHub()
            mutate(client)
            with self.subTest(mutate=mutate), self.assertRaises(verifier.Rejected):
                client.evaluate()

    def test_run_provenance_jobs_and_artifacts(self):
        cases = [
            lambda c: c.run.update(event="push"),
            lambda c: c.run.update(path=".github/workflows/other.yml"),
            lambda c: c.run.update(pull_requests=[]),
            lambda c: c.run.update(pull_requests=[{"number": 42}, {"number": 43}]),
            lambda c: c.run.update(referenced_workflows=[]),
            lambda c: c.run["referenced_workflows"][0].update(sha="e" * 40),
            lambda c: c.run["referenced_workflows"][0].update(path=live.PRODUCER_PATH + "@main"),
            lambda c: c.run.update(conclusion="failure"),
            lambda c: c.jobs[0].update(conclusion="failure"),
            lambda c: c.jobs.clear(),
            lambda c: c.jobs.append(copy.deepcopy(c.jobs[0])),
            lambda c: c.artifacts.append(copy.deepcopy(c.artifacts[0])),
            lambda c: c.artifacts[0].update(expired=True),
            lambda c: setattr(c, "archive", archive(json.dumps(dict(result(), exit_code=2)).encode())),
            lambda c: setattr(c, "archive", archive(json.dumps(dict(result(), refreshed=False)).encode())),
            lambda c: setattr(c, "archive", archive(json.dumps(dict(result(), run_attempt="1")).encode())),
        ]
        for mutate in cases:
            client = FixtureGitHub()
            mutate(client)
            with self.subTest(mutate=mutate), self.assertRaises(verifier.Rejected):
                client.evaluate()

    def test_missing_evidence_and_unreviewed_caller_fail(self):
        for mutate in (lambda c: c.artifacts.clear(),
                       lambda c: c.policy["roots"][ROOT].update(caller_blob="0" * 40)):
            client = FixtureGitHub()
            mutate(client)
            with self.subTest(mutate=mutate), self.assertRaises(verifier.Rejected):
                client.evaluate(deadline=time.monotonic())

    def test_local_module_consumers_require_independent_evidence(self):
        client = FixtureGitHub()
        second = "terraform/consumer"
        client.policy["roots"][second] = dict(client.policy["roots"][ROOT])
        client.policy["locks"][LOCK].append(second)
        client.artifacts.append({"name": verifier.artifact_name(second), "id": 2,
                                 "expired": False, "size_in_bytes": 100})
        client.extra_archives["/actions/artifacts/2/zip"] = archive(
            json.dumps(dict(result(), root=second)).encode())
        self.assertEqual(set(client.evaluate()), {ROOT, second})
        client.artifacts.pop()
        ticks = iter([0, 0, 1])
        with self.assertRaisesRegex(verifier.Rejected, "timed out"):
            live.evaluate(client, client.policy, "pull_request_target", client.event_pr,
                          1, clock=lambda: next(ticks), sleep=lambda _: None)

    def test_ambiguous_runs_and_unknown_result_are_rejected(self):
        client = FixtureGitHub()
        original = client.get

        def duplicate_run(path, *, binary=False):
            value = original(path, binary=binary)
            if "workflow_runs" in value:
                value["workflow_runs"].append(copy.deepcopy(value["workflow_runs"][0]))
                value["total_count"] += 1
            return value

        client.get = duplicate_run
        with self.assertRaisesRegex(verifier.Rejected, "ambiguous"):
            client.evaluate()
        client = FixtureGitHub()
        client.artifacts.append({"name": verifier.artifact_name("terraform/unknown"),
                                 "id": 2, "expired": False, "size_in_bytes": 100})
        with self.assertRaisesRegex(verifier.Rejected, "unexpected"):
            client.evaluate()

    def test_freshness_is_rechecked(self):
        for mutate in (
            lambda c: c.pr["head"].update(sha="e" * 40),
            lambda c: c.pr["base"].update(sha="e" * 40),
            lambda c: c.pr.update(merge_commit_sha="e" * 40),
            lambda c: c.pr.update(labels=[{"name": "stop"}]),
            lambda c: c.reviews.append({"state": "CHANGES_REQUESTED"}),
        ):
            client = FixtureGitHub()
            client.on_pr_read = lambda c: mutate(c) if c.pr_reads == 2 else None
            with self.subTest(mutate=mutate), self.assertRaises(verifier.Rejected):
                client.evaluate()
        client = FixtureGitHub()
        client.on_run_read = lambda c: c.run.update(run_attempt=3) if c.run_reads == 2 else None
        with self.assertRaises(verifier.Rejected):
            client.evaluate()
        client = FixtureGitHub()
        client.on_run_read = lambda c: c.artifacts[0].update(id=2) if c.run_reads == 2 else None
        with self.assertRaises(verifier.Rejected):
            client.evaluate()

    def test_incomplete_policy_is_rejected(self):
        for field in ("bot_id", "repository_id", "producer_sha", "roots", "locks"):
            client = FixtureGitHub()
            del client.policy[field]
            with self.subTest(field=field), self.assertRaises(verifier.Rejected):
                client.evaluate()
        client = FixtureGitHub()
        client.policy["locks"][LOCK] = ["terraform/other"]
        client.policy["roots"]["terraform/other"] = client.policy["roots"][ROOT]
        with self.assertRaises(verifier.Rejected):
            client.evaluate()

    def test_readiness_guard_is_not_the_only_missing_prerequisite(self):
        client = FixtureGitHub()
        with tempfile.TemporaryDirectory() as temp:
            event_path = Path(temp) / "event.json"
            event_path.write_text(json.dumps({"pull_request": client.event_pr}))
            env = {"GITHUB_REPOSITORY": live.REPOSITORY, "GITHUB_EVENT_PATH": str(event_path),
                   "GITHUB_EVENT_NAME": "pull_request_target", "GH_TOKEN": "fixture-token"}
            with patch.dict(os.environ, env), patch.object(verifier, "DEPLOYMENT_READY", True), \
                    patch.object(live, "GitHub", return_value=client), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(verifier.main(), 1)


class PaginationTests(unittest.TestCase):
    def test_bounded_pages_and_truncation(self):
        class Pages(live.GitHub):
            def __init__(self, pages):
                self.pages = pages

            def get(self, path, *, binary=False):
                return self.pages[path]

        pages = {
            "/files?per_page=100&page=1": [1] * 100,
            "/files?per_page=100&page=2": [2],
        }
        self.assertEqual(len(Pages(pages).list("/files")), 101)
        pages = {"/runs?per_page=100&page=1": {"total_count": 2, "workflow_runs": [1]}}
        with self.assertRaises(verifier.Rejected):
            Pages(pages).list("/runs", "workflow_runs")
        pages = {f"/files?per_page=100&page={page}": [1] * 100
                 for page in range(1, live.MAX_PAGES + 1)}
        with self.assertRaises(verifier.Rejected):
            Pages(pages).list("/files")

    def test_get_bounds_and_read_errors(self):
        class Response:
            def __init__(self, value):
                self.value = value

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def read(self, size):
                return self.value[:size]

        class Opener:
            def __init__(self, value):
                self.value = value

            def open(self, request, timeout):
                if isinstance(self.value, Exception):
                    raise self.value
                return Response(self.value)

        client = live.GitHub("read-only-token", time.monotonic() + 10)
        client.opener = Opener(b'{"key":"value"}')
        self.assertEqual(client.get("/test"), {"key": "value"})
        client.opener = Opener(b"x" * (verifier.MAX_ARCHIVE_BYTES + 1))
        with self.assertRaises(verifier.Rejected):
            client.get("/test", binary=True)
        client.opener = Opener(urllib.error.URLError("failure"))
        with self.assertRaises(verifier.Rejected):
            client.get("/test")
        with self.assertRaises(verifier.Rejected):
            client.get("//other.example")

    def test_redirect_never_forwards_authentication(self):
        handler = live.NoAuthorizationRedirect()
        request = urllib.request.Request("https://api.github.com/test",
                                         headers={"Authorization": "Bearer token"})
        with patch.object(urllib.request.HTTPRedirectHandler, "redirect_request",
                          return_value=urllib.request.Request(
                              "https://example.com/archive",
                              headers={"Authorization": "Bearer token"})):
            redirected = handler.redirect_request(request, None, 302, "", {}, "https://example.com/archive")
            self.assertIsNone(redirected.get_header("Authorization"))
        with self.assertRaises(verifier.Rejected):
            handler.redirect_request(request, None, 302, "", {}, "http://example.com/archive")


if __name__ == "__main__":
    unittest.main()
