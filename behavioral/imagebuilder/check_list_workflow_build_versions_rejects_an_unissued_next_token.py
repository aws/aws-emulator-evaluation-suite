"""list-workflow-build-versions-rejects-an-unissued-next-token."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-workflow-build-versions-rejects-an-unissued-next-token"
GROUP = "pagination"
SERVICES = ["imagebuilder"]

_DOC = """name: sim2real-token-test
description: Launches and terminates a test instance; never run by this check.
schemaVersion: 1.0
steps:
  - name: RaiseHost
    action: LaunchInstance
    onFailure: Abort
    inputs:
      waitFor: "ssmAgent"
  - name: DropHost
    action: TerminateInstance
    onFailure: Continue
    inputs:
      instanceId.$: "$.stepOutputs.RaiseHost.instanceId"
"""
_UNISSUED = "dW5pc3N1ZWQtd29ya2Zsb3ctcGFnZQ=="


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


def _refusal(fn):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListWorkflowBuildVersions refuses a nextToken it never issued, while the token it did
    issue for the same request returns the remaining build version.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/APIReference/API_ListWorkflowBuildVersions.html
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-wtok-")
    arns = set()
    for version in ("1.4.0", "1.5.0"):
        arn = ib.create_workflow(
            name=name,
            semanticVersion=version,
            type="TEST",
            data=_DOC,
            clientToken=str(uuid.uuid4()),
            tags={"sim2real": CHECK},
        )["workflowBuildVersionArn"]
        ctx.on_cleanup(
            _teardown(lambda a=arn: ib.delete_workflow(workflowBuildVersionArn=a), "ResourceNotFoundException")
        )
        arns.add(arn)
    wildcard = f"arn:aws:imagebuilder:{ctx.region}:{ctx.account}:workflow/test/{name}/x.x.x"

    # A list right after the creates may lag; read until both builds are listed.
    deadline = time.monotonic() + 60
    while True:
        listed = {w["arn"] for w in ib.list_workflow_build_versions(workflowVersionArn=wildcard)["workflowSummaryList"]}
        if listed == arns:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the wildcard listed {len(listed)} of the 2 builds after 60 s")
        time.sleep(2)

    first = ib.list_workflow_build_versions(workflowVersionArn=wildcard, maxResults=1)
    assert len(first["workflowSummaryList"]) == 1, f"first page of one held {first['workflowSummaryList']!r}"
    assert first.get("nextToken"), "a first page of one out of two builds carried no nextToken"

    got = _refusal(
        lambda: ib.list_workflow_build_versions(workflowVersionArn=wildcard, maxResults=1, nextToken=_UNISSUED)
    )
    expected = (
        "InvalidParameterValueException",
        "The value supplied for parameter 'nextToken' is not valid. The provided token does not meet the required format.",
    )
    assert got == expected, f"an unissued nextToken gave {got!r}, expected {expected!r}"

    second = ib.list_workflow_build_versions(workflowVersionArn=wildcard, maxResults=1, nextToken=first["nextToken"])
    pages = [w["arn"] for w in first["workflowSummaryList"]] + [w["arn"] for w in second["workflowSummaryList"]]
    assert sorted(pages) == sorted(arns), f"the issued token's two pages held {pages!r}, want {sorted(arns)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
