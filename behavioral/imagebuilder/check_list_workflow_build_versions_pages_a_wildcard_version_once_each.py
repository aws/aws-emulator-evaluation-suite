"""list-workflow-build-versions-pages-a-wildcard-version-once-each."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-workflow-build-versions-pages-a-wildcard-version-once-each"
GROUP = "pagination"
SERVICES = ["imagebuilder"]

_BUILD_DOC = """name: sim2real-paged-test
description: Launches and terminates a test instance; never run by this check.
schemaVersion: 1.0
steps:
  - name: OpenTestHost
    action: LaunchInstance
    onFailure: Abort
    inputs:
      waitFor: "ssmAgent"
  - name: CloseTestHost
    action: TerminateInstance
    onFailure: Continue
    inputs:
      instanceId.$: "$.stepOutputs.OpenTestHost.instanceId"
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(ib, version_arn: str) -> list[list[str]]:
    """Every page of build-version ARNs for ``version_arn``, one result per page."""
    pages: list[list[str]] = []
    token = None
    for _ in range(10):
        kwargs = {"workflowVersionArn": version_arn, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        resp = ib.list_workflow_build_versions(**kwargs)
        pages.append([w["arn"] for w in resp["workflowSummaryList"]])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"still paging after 10 pages of one: {pages!r}")


def _walk_until(ib, version_arn: str, want: set[str]) -> list[list[str]]:
    """Re-walk until the flattened pages hold exactly ``want`` (a fresh write may lag a list)."""
    deadline = time.monotonic() + 60
    while True:
        pages = _walk(ib, version_arn)
        if {a for page in pages for a in page} == want:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(f"listing {version_arn.rsplit('/', 1)[-1]} gave pages {pages!r}, want {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListWorkflowBuildVersions with an x.x.x ARN pages every semantic version of the workflow
    exactly once, an exact version ARN narrows to its build, and a deleted version drops out.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/APIReference/API_ListWorkflowBuildVersions.html
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-wbv-")
    built = {}
    for version in ("3.1.0", "3.2.0", "4.0.0"):
        arn = ib.create_workflow(
            name=name,
            semanticVersion=version,
            type="TEST",
            data=_BUILD_DOC,
            clientToken=str(uuid.uuid4()),
            tags={"sim2real": CHECK},
        )["workflowBuildVersionArn"]
        ctx.on_cleanup(
            _teardown(lambda a=arn: ib.delete_workflow(workflowBuildVersionArn=a), "ResourceNotFoundException")
        )
        assert arn.endswith(f"/{name}/{version}/1"), f"build version ARN of {version} ends {arn[-40:]!r}"
        built[version] = arn

    base = f"arn:aws:imagebuilder:{ctx.region}:{ctx.account}:workflow/test/{name}"
    pages = _walk_until(ib, f"{base}/x.x.x", set(built.values()))
    flat = [a for page in pages for a in page]
    assert len(flat) == len(set(flat)) == 3, f"wildcard pages repeated or lost an entry: {pages!r}"
    assert all(len(page) <= 1 for page in pages), f"a page exceeded maxResults=1: {pages!r}"

    minor = _walk_until(ib, f"{base}/3.x.x", {built["3.1.0"], built["3.2.0"]})
    assert sorted(a for page in minor for a in page) == sorted([built["3.1.0"], built["3.2.0"]]), (
        f"3.x.x listed {minor!r}"
    )
    exact = ib.list_workflow_build_versions(workflowVersionArn=f"{base}/3.2.0")["workflowSummaryList"]
    assert [(w["arn"], w["version"], w["name"]) for w in exact] == [(built["3.2.0"], "3.2.0", name)], (
        f"the exact 3.2.0 ARN listed {exact!r}"
    )

    ib.delete_workflow(workflowBuildVersionArn=built["3.2.0"])
    remaining = _walk_until(ib, f"{base}/x.x.x", {built["3.1.0"], built["4.0.0"]})
    assert sorted(a for page in remaining for a in page) == sorted([built["3.1.0"], built["4.0.0"]]), (
        f"after deleting 3.2.0 the wildcard listed {remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
