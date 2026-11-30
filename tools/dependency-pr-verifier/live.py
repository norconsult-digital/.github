"""Dormant, read-only candidate evaluator. Success is not authorization evidence."""

import base64
import binascii
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from verifier import MAX_ARCHIVE_BYTES, Rejected, SHA, artifact_name, read_result, require, unique_object, validate_result

REPOSITORY = "norconsult-digital/platform"
PRODUCER_PATH = "norconsult-digital/.github/.github/workflows/template-deploy-terraform.yml"
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_PAGES = 10
PAGE_SIZE = 100
WAIT_SECONDS = 600
POLL_SECONDS = 10


class NoAuthorizationRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(urllib.parse.urlsplit(newurl).scheme == "https", "unsafe redirect")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            redirected.remove_header("Authorization")
        return redirected


class GitHub:
    def __init__(self, token, deadline):
        require(type(token) is str and bool(token), "missing read-only token")
        self.deadline = deadline
        self.token = token
        self.opener = urllib.request.build_opener(NoAuthorizationRedirect())

    def get(self, path, *, binary=False):
        require(type(path) is str and path.startswith("/") and not path.startswith("//"),
                "invalid API path")
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "API deadline exceeded")
        request = urllib.request.Request(
            "https://api.github.com/repos/" + REPOSITORY + path,
            headers={"Authorization": "Bearer " + self.token,
                     "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"},
        )
        limit = MAX_ARCHIVE_BYTES if binary else MAX_RESPONSE_BYTES
        try:
            with self.opener.open(request, timeout=min(10, remaining)) as response:
                body = response.read(limit + 1)
            require(len(body) <= limit, "API response too large")
            return body if binary else json.loads(body.decode("utf-8"), object_pairs_hook=unique_object)
        except (urllib.error.URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Rejected("GitHub API request failed") from exc

    def list(self, path, key=None):
        items = []
        total = None
        for page in range(1, MAX_PAGES + 1):
            sep = "&" if "?" in path else "?"
            response = self.get(path + sep + f"per_page={PAGE_SIZE}&page={page}")
            if key is not None:
                require(type(response) is dict and type(response.get("total_count")) is int and
                        type(response.get(key)) is list, "invalid paginated response")
                if total is None:
                    total = response["total_count"]
                require(response["total_count"] == total and 0 <= total <= MAX_PAGES * PAGE_SIZE,
                        "unstable or excessive result count")
                values = response[key]
            else:
                values = response
            require(type(values) is list and len(values) <= PAGE_SIZE, "invalid page")
            items.extend(values)
            if len(values) < PAGE_SIZE:
                require(total is None or total == len(items), "incomplete paginated response")
                return items
        require(total is not None and total == len(items), "pagination limit reached")
        return items


def parse_lock(data):
    require(type(data) is bytes and len(data) <= MAX_RESPONSE_BYTES, "invalid lock file size")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Rejected("invalid lock encoding") from exc
    pattern = re.compile(r'\s+|\#[^\n]*|//[^\n]*|"(?:[A-Za-z0-9_./:+~=<> ,\-])*"|'
                         r'[A-Za-z_][A-Za-z_0-9]*|[][{}=,]')
    tokens = []
    offset = 0
    while offset < len(text):
        match = pattern.match(text, offset)
        require(match is not None, "unsupported lock syntax")
        token = match.group()
        offset = match.end()
        if not token.isspace() and not token.startswith(("#", "//")):
            tokens.append(token)
    index = 0

    def take(expected=None):
        nonlocal index
        require(index < len(tokens), "truncated lock file")
        token = tokens[index]
        index += 1
        require(expected is None or token == expected, "unsupported lock structure")
        return token

    def quoted():
        token = take()
        require(token.startswith('"') and token.endswith('"'), "expected literal string")
        return token[1:-1]

    providers = {}
    while index < len(tokens):
        take("provider")
        name = quoted()
        require(re.fullmatch(r"[a-z0-9.-]+/[a-z0-9_-]+/[a-z0-9_-]+", name) and
                name not in providers, "invalid or duplicate provider")
        take("{")
        attrs = {}
        while index < len(tokens) and tokens[index] != "}":
            key = take()
            require(key in ("version", "constraints", "hashes") and key not in attrs,
                    "invalid provider attribute")
            take("=")
            if key == "hashes":
                take("[")
                hashes = []
                while index < len(tokens) and tokens[index] != "]":
                    value = quoted()
                    require(re.fullmatch(r"(?:h1:[A-Za-z0-9+/]+={0,2}|zh:[0-9a-f]{64})", value),
                            "invalid provider hash")
                    hashes.append(value)
                    if index < len(tokens) and tokens[index] != "]":
                        take(",")
                take("]")
                require(hashes and len(hashes) == len(set(hashes)), "invalid hashes")
                attrs[key] = tuple(sorted(hashes))
            else:
                attrs[key] = quoted()
        take("}")
        require(set(attrs) in ({"version", "hashes"}, {"version", "constraints", "hashes"}),
                "missing provider attributes")
        require(re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", attrs["version"]),
                "unsupported provider version")
        providers[name] = attrs
    require(providers, "empty lock file")
    return providers


def dependency_change(before, after):
    old, new = parse_lock(before), parse_lock(after)
    require(old.keys() == new.keys(), "provider additions and removals are unsupported")
    changed = False
    for provider in old:
        a, b = old[provider], new[provider]
        require(a.get("constraints") == b.get("constraints"), "constraint changes are unsupported")
        if a != b:
            require(a["version"] != b["version"] and a["hashes"] != b["hashes"],
                    "only version updates with changed hashes are supported")
            changed = True
    require(changed, "no provider version update")


def file_contents(client, path, ref):
    response = client.get("/contents/" + urllib.parse.quote(path, safe="/") + "?ref=" + ref)
    require(type(response) is dict and response.get("type") == "file" and
            response.get("encoding") == "base64" and type(response.get("content")) is str and
            type(response.get("size")) is int and 0 <= response["size"] <= MAX_RESPONSE_BYTES,
            "invalid content response")
    try:
        data = base64.b64decode(response["content"].replace("\n", ""), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise Rejected("invalid file encoding") from exc
    require(len(data) == response["size"], "file size mismatch")
    blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    require(response.get("sha") == blob, "file blob mismatch")
    return data, blob


def validate_policy(policy):
    require(type(policy) is dict and policy.get("repository") == REPOSITORY, "invalid repository policy")
    require(type(policy.get("repository_id")) is int and policy["repository_id"] > 0,
            "missing reviewed repository ID")
    require(type(policy.get("bot_id")) is int and policy["bot_id"] > 0, "missing reviewed bot ID")
    require(type(policy.get("producer_sha")) is str and SHA.fullmatch(policy["producer_sha"]),
            "missing reviewed producer SHA")
    roots, locks = policy.get("roots"), policy.get("locks")
    require(type(roots) is dict and roots and type(locks) is dict and locks, "missing reviewed root policy")
    for root, mapping in roots.items():
        artifact_name(root)
        require(type(mapping) is dict and
                type(mapping.get("workflow")) is str and
                re.fullmatch(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml", mapping["workflow"]) and
                type(mapping.get("caller_blob")) is str and SHA.fullmatch(mapping["caller_blob"]) and
                type(mapping.get("plan_job")) is str and bool(mapping["plan_job"]),
                "invalid reviewed caller mapping")
    for path, consumers in locks.items():
        require(type(path) is str and path.endswith("/.terraform.lock.hcl") and
                type(consumers) is list and consumers and
                all(type(root) is str and root in roots for root in consumers) and
                len(consumers) == len(set(consumers)), "invalid reviewed lock mapping")
        lock_root = path[:-len("/.terraform.lock.hcl")]
        artifact_name(lock_root)
        require(lock_root in consumers, "lock root is missing from consumers")


def current_pr(client, number, policy, event_pr):
    pr = client.get("/pulls/" + str(number))
    require(pr["number"] == number and pr["state"] == "open" and pr["draft"] is False,
            "PR is not open and ready")
    require(pr["user"]["id"] == policy["bot_id"] and pr["user"]["type"] == "Bot",
            "unrecognized author")
    for side in ("base", "head"):
        require(pr[side]["repo"]["id"] == policy["repository_id"] and
                pr[side]["repo"]["full_name"] == REPOSITORY and
                type(pr[side]["sha"]) is str and SHA.fullmatch(pr[side]["sha"]) and
                pr[side]["sha"] == event_pr[side]["sha"], "repository or revision mismatch")
    require(pr["base"]["ref"] == "main" and type(pr["head"]["ref"]) is str and
            bool(pr["head"]["ref"]), "unsupported branch")
    require(pr["mergeable"] is True and type(pr["merge_commit_sha"]) is str and
            SHA.fullmatch(pr["merge_commit_sha"]), "merge commit not ready")
    require(type(pr["labels"]) is list and not any(
        label["name"].lower() in {"stop", "hold", "do-not-merge"} for label in pr["labels"]),
        "operational hold")
    reviews = client.list("/pulls/" + str(number) + "/reviews")
    require(not any(review["state"] == "CHANGES_REQUESTED" for review in reviews),
            "changes requested (including historical requests)")
    ref = client.get("/git/ref/heads/main")
    require(ref["object"]["sha"] == pr["base"]["sha"], "base branch changed")
    compare = client.get("/compare/" + pr["base"]["sha"] + "..." + pr["head"]["sha"])
    require(compare["behind_by"] == 0 and compare["status"] in ("ahead", "identical"),
            "head is not up to date")
    return pr


def matching_run(client, pr, mapping, policy):
    workflow = urllib.parse.quote(mapping["workflow"].rsplit("/", 1)[-1], safe="")
    runs = client.list("/actions/workflows/" + workflow + "/runs?event=pull_request&head_sha=" +
                       pr["head"]["sha"], "workflow_runs")
    candidates = [run for run in runs if run["head_branch"] == pr["head"]["ref"]]
    require(len(candidates) <= 1, "ambiguous workflow runs")
    if not candidates:
        return None
    run_id = candidates[0]["id"]
    require(type(run_id) is int and run_id > 0, "invalid workflow run ID")
    run = client.get("/actions/runs/" + str(run_id))
    require(run["id"] == run_id and run["event"] == "pull_request" and
            run["path"] == mapping["workflow"] and run["head_sha"] == pr["head"]["sha"] and
            run["head_branch"] == pr["head"]["ref"] and
            run["repository"]["id"] == policy["repository_id"] and
            run["head_repository"]["id"] == policy["repository_id"], "workflow run mismatch")
    prs = run["pull_requests"]
    require(type(prs) is list and len(prs) == 1 and prs[0]["number"] == pr["number"],
            "workflow run PR association is missing or ambiguous")
    require(type(run["run_attempt"]) is int and run["run_attempt"] > 0, "invalid run attempt")
    refs = run["referenced_workflows"]
    require(type(refs) is list and all(type(ref) is dict and type(ref.get("path")) is str for ref in refs),
            "invalid referenced workflows")
    refs = [ref for ref in refs if ref["path"].partition("@")[0] == PRODUCER_PATH]
    require(len(refs) == 1 and refs[0]["path"] == PRODUCER_PATH + "@" + policy["producer_sha"] and
            refs[0].get("sha") == policy["producer_sha"], "producer revision mismatch")
    if run["status"] != "completed":
        return None
    require(run["conclusion"] == "success", "producer workflow failed")
    return run


def verify_root(client, pr, root, mapping, policy):
    run = matching_run(client, pr, mapping, policy)
    if run is None:
        return None
    run_id, attempt = run["id"], run["run_attempt"]
    jobs = client.list(f"/actions/runs/{run_id}/attempts/{attempt}/jobs", "jobs")
    jobs = [job for job in jobs if job["name"] == mapping["plan_job"]]
    require(len(jobs) == 1 and jobs[0]["status"] == "completed" and
            jobs[0]["conclusion"] == "success", "plan job missing or failed")
    artifacts = client.list(f"/actions/runs/{run_id}/artifacts", "artifacts")
    known_names = {artifact_name(known_root) for known_root in policy["roots"]}
    result_names = [item["name"] for item in artifacts
                    if item["name"].startswith("terraform-plan-result-")]
    require(len(result_names) == len(set(result_names)) and
            all(name in known_names for name in result_names), "unexpected or duplicate plan artifacts")
    matches = [item for item in artifacts if item["name"] == artifact_name(root)]
    if not matches:
        return None
    require(len(matches) == 1, "duplicate plan artifacts")
    item = matches[0]
    require(item["expired"] is False and type(item["id"]) is int and item["id"] > 0 and
            type(item["size_in_bytes"]) is int and 0 <= item["size_in_bytes"] <= MAX_ARCHIVE_BYTES,
            "invalid plan artifact")
    data = client.get(f"/actions/artifacts/{item['id']}/zip", binary=True)
    validate_result(read_result(data), {
        "repository": REPOSITORY, "pr_number": pr["number"], "head_sha": pr["head"]["sha"],
        "base_sha": pr["base"]["sha"], "merge_sha": pr["merge_commit_sha"],
        "run_id": str(run_id), "run_attempt": str(attempt), "root": root,
    })
    return run_id, attempt, item["id"], hashlib.sha256(data).hexdigest()


def evaluate(client, policy, event_name, event_pr, deadline, *, clock=time.monotonic, sleep=time.sleep):
    """Evaluate only against independently reviewed policy and acquired API data."""
    validate_policy(policy)
    require(event_name == "pull_request_target", "unsupported event")
    require(type(event_pr) is dict and type(event_pr.get("number")) is int and event_pr["number"] > 0,
            "invalid event PR")
    number = event_pr["number"]
    pr = current_pr(client, number, policy, event_pr)
    files = client.list(f"/pulls/{number}/files")
    require(type(pr["changed_files"]) is int and 0 < pr["changed_files"] == len(files),
            "incomplete or empty diff")
    roots = set()
    seen = set()
    for file in files:
        path = file["filename"]
        require(path in policy["locks"] and path not in seen and file["status"] == "modified",
                "unsupported or duplicate changed file")
        seen.add(path)
        before, _ = file_contents(client, path, pr["base"]["sha"])
        after, _ = file_contents(client, path, pr["head"]["sha"])
        dependency_change(before, after)
        roots.update(policy["locks"][path])
    require(roots, "no affected roots")
    for root in sorted(roots):
        mapping = policy["roots"][root]
        for ref in (pr["base"]["sha"], pr["head"]["sha"]):
            _, blob = file_contents(client, mapping["workflow"], ref)
            require(blob == mapping["caller_blob"], "caller workflow is not reviewed")
    observed = {}
    while clock() < deadline:
        observed = {root: verify_root(client, pr, root, policy["roots"][root], policy)
                    for root in sorted(roots)}
        if all(observed.values()):
            break
        sleep(min(POLL_SECONDS, max(0, deadline - clock())))
    require(len(observed) == len(roots) and all(observed.values()), "plan evidence timed out")
    fresh = current_pr(client, number, policy, event_pr)
    require(fresh["merge_commit_sha"] == pr["merge_commit_sha"] and
            fresh["head"]["ref"] == pr["head"]["ref"] and
            fresh["changed_files"] == pr["changed_files"], "PR changed during evaluation")
    for root in sorted(roots):
        evidence = verify_root(client, fresh, root, policy["roots"][root], policy)
        require(evidence == observed[root], "producer run or evidence changed")
    return observed
