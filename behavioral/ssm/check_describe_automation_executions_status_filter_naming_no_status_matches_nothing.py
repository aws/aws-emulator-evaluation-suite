"""describe-automation-executions-status-filter-naming-no-status-matches-nothing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-automation-executions-status-filter-naming-no-status-matches-nothing"
GROUP = "automation-filters"
SERVICES = ["ssm"]

_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
          "CompletedWithFailure", "Rejected", "Exited"}
_NOT_A_STATUS = "Finished"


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


def _ended(ssm, ctx, execution_id: str) -> str:
    deadline = time.monotonic() + min(120.0, (ctx.time_left() or 900.0) - 30)
    while True:
        status = ssm.get_automation_execution(
            AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]
        if status in _ENDED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {status!r} at the deadline")
        time.sleep(2)


def _listed(ssm, filters: list) -> dict:
    found = {}
    for page in ssm.get_paginator("describe_automation_executions").paginate(Filters=filters):
        for meta in page["AutomationExecutionMetadataList"]:
            found[meta["AutomationExecutionId"]] = meta["AutomationExecutionStatus"]
    return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAutomationExecutions answers an ExecutionStatus filter value that names no status
    with an empty list rather than a refusal, while the value Success lists the finished run.
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-statusfilter-rb-")
    content = json.dumps({
        "schemaVersion": "0.3",
        "mainSteps": [{"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
    })
    ssm.create_document(Name=doc, Content=content, DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    run_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
    status = _ended(ssm, ctx, run_id)
    assert status == "Success", f"the one-second sleep run ended {status!r}, expected 'Success'"

    def legal() -> dict:
        deadline = time.monotonic() + 60
        while True:
            got = _listed(ssm, [{"Key": "DocumentNamePrefix", "Values": [doc]},
                                {"Key": "ExecutionStatus", "Values": ["Success"]}])
            if run_id in got or time.monotonic() > deadline:
                return got
            time.sleep(2)

    before = legal()
    assert before == {run_id: "Success"}, (
        f"the Success filter on this runbook listed {len(before)} run(s) with statuses "
        f"{sorted(before.values())!r}, expected only the finished run"
    )

    unknown = _listed(ssm, [{"Key": "DocumentNamePrefix", "Values": [doc]},
                            {"Key": "ExecutionStatus", "Values": [_NOT_A_STATUS]}])
    assert unknown == {}, (
        f"an ExecutionStatus filter of {_NOT_A_STATUS!r} listed {len(unknown)} run(s) with "
        f"statuses {sorted(unknown.values())!r}, expected none"
    )

    after = legal()
    assert after == before, (
        f"after the unmatched filter the Success filter listed {sorted(after.values())!r}, "
        f"expected the same finished run as before"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
