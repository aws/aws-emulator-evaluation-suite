"""workflow-naming-an-absent-log-group-as-structured-log-destination-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workflow-naming-an-absent-log-group-as-structured-log-destination-rejected"
GROUP = "cross-service"
SERVICES = ["logs", "transfer"]

_WORKFLOW_ID = re.compile(r"^w-[a-z0-9]{17}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _workflows_described(transfer, description: str) -> list:
    ids = []
    for page in transfer.get_paginator("list_workflows").paginate():
        ids.extend(w["WorkflowId"] for w in page["Workflows"] if w.get("Description") == description)
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateWorkflow refuses a StructuredLogDestinations log group that does not exist and creates
    no workflow; once that log group exists the identical request succeeds and reads back the ARN.

    Reference: https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateWorkflow.html
    """
    logs = ctx.client("logs")
    transfer = ctx.client("transfer")
    group = ctx.unique_name("sim2real-xsvc-wflog-")
    description = f"sim2real {group}"
    destination = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"
    request = {
        "Description": description,
        "Steps": [{"Type": "TAG", "TagStepDetails": {
            "Name": "mark-upload", "SourceFileLocation": "${original.file}",
            "Tags": [{"Key": "stage", "Value": "received"}]}}],
        "StructuredLogDestinations": [destination],
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    code, message = _refusal(lambda: transfer.create_workflow(**request))
    # The message names the run's own log group; only the text around that name is graded.
    stable = re.sub(r"resource \S+ was not found$", "resource <log group> was not found",
                    message or "")
    assert (code, stable) == ("InvalidRequestException",
                              "Unable to create logging. Log destination resource <log group> "
                              "was not found"), (
        f"a workflow logging to an absent log group answered {(code, message)!r}")
    stray = _workflows_described(transfer, description)
    assert stray == [], f"the refused request left workflows behind: {stray!r}"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))

    workflow = transfer.create_workflow(**request)["WorkflowId"]
    ctx.on_cleanup(_teardown(lambda: transfer.delete_workflow(WorkflowId=workflow),
                             "ResourceNotFoundException"))
    assert _WORKFLOW_ID.fullmatch(workflow), f"WorkflowId {workflow!r} is not w- and 17 [a-z0-9]"
    read = transfer.describe_workflow(WorkflowId=workflow)["Workflow"]
    assert read.get("StructuredLogDestinations") == [destination], (
        f"the workflow's log destinations read back as {read.get('StructuredLogDestinations')!r}")
    assert [s["Type"] for s in read["Steps"]] == ["TAG"], f"steps read back as {read['Steps']!r}"
    listed = _workflows_described(transfer, description)
    assert listed == [workflow], f"workflows carrying this description: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
