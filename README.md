## Norconsult Digital

Organization GitHub profile & shared workflow template library.

### What is this?
This `.github` repo holds:
- the org profile
- Reusable GitHub Actions workflow templates in `workflow-templates/`

### Use a template
Actions → New workflow → Pick a Norconsult Digital template → Commit. Edit only the marked customization spots.

### Add or update a template
PR with the `.yml` plus matching `.properties.json`. Keep it small, clear, and tested.

### Terraform plan result
The reusable [Terraform deploy workflow](.github/workflows/template-deploy-terraform.yml)
uploads a machine-readable result for successful pull request plans (exit code
0 or 2). The artifact is named `terraform-plan-result-<sha256>`, where the
suffix is the lowercase SHA-256 of the UTF-8 POSIX-normalized, repository-relative
root (`.` for the repository root). Absolute and escaping paths are rejected.
It contains only `result.json` and is retained for seven days.

The JSON contains `schema_version` (integer 1), `repository`, `pr_number`
(integer), `head_sha`, `base_sha`, `merge_sha`, `run_id` and `run_attempt`
(strings), `root` (string), `refreshed` (boolean), and `exit_code` (integer 0
or 2). `merge_sha` is the pull request workflow's checkout revision. Consumers
must verify the result against the trusted workflow run, PR revisions and
expected roots; a no-change decision also requires `refreshed: true` and
`exit_code: 0`. A failed or skipped plan does not produce a result.

**Security limitation:** these records are not currently trusted authorization
evidence. PR-controlled Terraform and providers execute on the producer runner
before the result is written; they may interfere with workflow command files,
outputs or later steps. Matching metadata and workflow SHA do not establish
independent provenance.

### Dependency PR verifier prototype

[The organization workflow](.github/workflows/automation-dependency-pr-verify.yml)
is an **unconfigured, evaluation-only prototype**, not an automerge control.
When triggered it always fails, including for human, mixed, unsupported and
Renovate PRs and merge groups. The source-controlled `DEPLOYMENT_READY` guard is
false, and the entrypoint has an empty policy even if that guard is changed.
Neither repository variables, PR data nor workflow inputs can enable it.
The [dormant evaluator](tools/dependency-pr-verifier/live.py) implements read-only
API acquisition and candidate checks, but is not executed while disabled and
cannot establish artifact provenance. Tests use mocked API responses and fabricated
artifacts, not the producer or a real organization ruleset. Run them with
`python3 -B -m unittest discover -s tools/dependency-pr-verifier -p 'test_*.py'`.

The candidate classifier permits only modifications of explicitly mapped
Terraform lock files with unchanged provider sets and constraints, and version
changes accompanied by changed hashes. Hash changes are not proof that hashes
belong to a release or that a package is safe. Unsupported syntax fails closed.
Terraform configuration, ALZ library/module updates, Helm and all other or
mixed changes remain ineligible. A plan exit code of zero only
means the plan observed no resource changes; it says nothing about package
safety. Local module consumers must be covered by a reviewed dependency graph,
not inferred from the changed file's directory; the policy maps each lock file
to all affected roots. No real bot identity, repository ID, root/caller map or
hardened producer revision has been configured or reviewed here.

The candidate evaluator bounds API pages to 1,000 items and responses to 1 MiB,
reads lock files and caller blobs at both PR revisions, verifies the exact
same-repository PR and bot identity, requires an unambiguous PR-associated run
and exact pinned reusable producer, and checks each mapped root's job and
bounded artifact. It polls for missing runs/artifacts for at most ten minutes;
an unknown mergeability, failed job or malformed response fails immediately.
It re-reads PR state, reviews, runs, jobs and artifacts before a candidate
result. It conservatively rejects any historical changes-requested review, even
if later resolved, and requires the API to provide an unambiguous PR association;
these choices can block legitimate PRs. Its output is never sufficient to
authorize a merge.

Before any authorization use, all of the following require separate review,
implementation and validation:

1. Isolate and attest the plan result against PR-controlled providers and code,
   including runner command files, outputs, credentials and later steps. Review
   the full runner and provider trust boundary. The producer currently at
   `6077ddd33d7e592ff05606bd8503dd9bf10a69dc` is not isolated; its external
   action refs are not all immutable. Pin and review every action and reusable
   workflow independently; a source workflow SHA does not pin external refs.
2. Independently review and validate the candidate evaluator and configure a
   complete, reviewed root-to-caller and lock-to-consumer policy, immutable
   Renovate identity and hardened producer. Validate concurrent runs, identical
   heads across PRs, reruns, pagination and missing or stale evidence against
   real GitHub API behavior. Labels can only stop evaluation, not authorize it.
   `merge_group` evidence is not supported by the current producer.
3. Use a separate server-side strict freshness/up-to-date rule without bypass:
   API re-reads alone cannot close races between verification and merge. Define
   how later reviews, holds, base updates and reruns invalidate a decision.
4. Prove trigger coverage, workflow identity, token read permissions, artifact
   access, bounded polling and timeout behavior on an enterprise-plan test org.
   Exercise producer failure, no-op and changed plans, missing evidence, forks,
   stale revisions, multiple runs and all unsupported cases. Verify rule insights
   and actual decisions; synthetic fixtures cannot prove producer security.
5. Resolve applicability and manual recovery before enforcement. A no-bypass
   required workflow that fails unsupported or ordinary PRs blocks them too.
   A Renovate review bypass, if ever granted, is actor-based for *all* its PRs;
   generic success for other PRs could also undermine CODEOWNER review if that
   actor can merge them. Do not rely on labels or recreate CODEOWNER semantics
   without proving the alternative. Manual review/fallback is not yet validated.

After review, an organization owner may separately create a platform-targeted
ruleset in **Evaluate**, never Active initially, with no bypass and the workflow
source pinned to a reviewed full commit SHA. Check that the selected SHA and
`job.workflow_repository`, `job.workflow_file_path` and `job.workflow_sha`
identify this repository and workflow; the workflow checks out its own code at
that SHA, not the PR head. Confirm organization workflow availability, permissions,
ruleset triggers, check names, polling/timeouts and manual recovery in the test
organization before considering any production change. This PR changes no
rulesets, review bypass, permissions, approvals or Renovate automerge settings.
GitHub documents that ruleset workflows ignore event filters and use only
default activity types (`opened`, `synchronize`, `reopened` for PRs and
`checks_requested` for merge groups). They do not run on events caused by
`GITHUB_TOKEN`, and existing PRs do not automatically run a newly added rule.
Review/hold changes do not themselves trigger this required workflow; resolve
that invalidation gap before relying on any successful result. Rule Insights
are recorded only after a merge or merge attempt. See
[GitHub's ruleset workflow troubleshooting](https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/troubleshooting-rules#troubleshooting-ruleset-workflows).

### APIM specification updates
The reusable workflow [apim-push-spec-pr.yml](.github/workflows/apim-push-spec-pr.yml)
turns backend OpenAPI exports into a pull request in the target repository.

- Only Segment versioning is supported: dated OpenAPI exports and
  `/api/<date>/<resource>` backend paths, using the fixed `apimartifacts` root.
- Callers must supply nonempty, explicit, space-separated `VERSIONS` and upload
  an `<API_NAME>-openapi` artifact containing one `<version>.json` per date.
  Unversioned proposals, implicit/latest dates and custom artifact roots are not supported.
- The target repository must contain `tools/apim/prepare_segment_specifications.py`.
  The workflow always invokes this tool to generate specifications, dated API
  metadata/backend URLs, test/stage/prod overrides, missing Segment version sets
  and product memberships. No opt-in configuration or raw-copy fallback is used.
- Existing baseline metadata and environment URLs must already satisfy the
  convention. The tool preserves API-specific authentication, required headers
  and usage descriptions; it neither migrates Query/Header version sets nor
  onboards a new API.
- Missing tools, failed preparation and invalid manifests stop the workflow
  before a proposal commit. Only allowlisted manifest files are staged, including
  unchanged intended artifacts so Git determines the actual diff. Side-channel
  files such as the manifest and tool stdout are never staged.
- The membership allowlist includes reviewed local files (such as `policy.xml`)
  under the requested API/date's product membership directories, not product-level
  policies. The platform tool owns baseline cloning and policy-backfill checks.
- Unchanged artifacts produce no commit or PR.
- Changes require review and merge before publishing; this workflow never deploys
  directly. Environment override changes require full artifact publication and
  the relevant environment approvals.

### Support / Questions
Contact the Platform team (internal) or open an issue in the repo using the template.
