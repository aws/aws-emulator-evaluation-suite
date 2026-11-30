"""cancelled-automation-never-runs-its-pending-step."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancelled-automation-never-runs-its-pending-step"
GROUP = "automation"
SERVICES = ["ssm"]

_FINISHED = ("Success", "Failed", "Cancelled", "TimedOut")

# A pause of caller-chosen length, then a step that writes a String parameter.
_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "sim2real runbook: hold, then write a marker parameter",
    "parameters": {
        "HoldFor": {"type": "String", "description": "ISO 8601 duration of the hold"},
        "MarkerName": {"type": "String", "description": "parameter the second step writes"},
    },
    "mainSteps": [
        {"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "{{ HoldFor }}"}},
        {
            "name": "writeMarker",
            "action": "aws:executeAwsApi",
            "inputs": {
                "Service": "ssm",
                "Api": "PutParameter",
                "Name": "{{ MarkerName }}",
                "Value": "written-by-second-step",
                "Type": "String",
            },
        },
    ],
}


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _execution(ssm, execution_id):
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)[
        "AutomationExecution"
    ]


def _until_status(ssm, execution_id, wanted, budget_s):
    """Read the execution until its status is one of ``wanted``; fail at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        execution = _execution(ssm, execution_id)
        if execution["AutomationExecutionStatus"] in wanted:
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution still {execution['AutomationExecutionStatus']!r} after "
                f"{budget_s:.0f}s, waiting for {wanted!r}"
            )
        time.sleep(2)


def _step_states(ssm, execution_id):
    return {
        s["StepName"]: s["StepStatus"]
        for s in ssm.describe_automation_step_executions(AutomationExecutionId=execution_id)[
            "StepExecutions"
        ]
    }


def _parameter_value(ssm, name):
    """The parameter's value, or None when it does not exist."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _cancel_and_settle(ssm, execution_id):
    """Cancel the execution and wait until it is finished, so its runbook can be deleted."""
    try:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AutomationExecutionNotFoundException":
            raise
        return
    _until_status(ssm, execution_id, _FINISHED, 180)


def _forget(fn, *gone):
    """A cleanup running ``fn``; only the resource's own not-found codes are swallowed."""

    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Cancelling an automation mid-step ends it Cancelled, marks that step Cancelled and leaves
    the next step Pending with its write never made, while an uncancelled twin makes the write.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")
    doc_name = ctx.unique_name("sim2real-behav-cancel-")
    twin_marker = "/" + ctx.unique_name("sim2real-behav-twin-mark-")
    held_marker = "/" + ctx.unique_name("sim2real-behav-held-mark-")

    ssm.create_document(
        Name=doc_name,
        Content=json.dumps(_RUNBOOK),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_forget(lambda: ssm.delete_document(Name=doc_name), "InvalidDocument"))
    for marker in (twin_marker, held_marker):
        ctx.on_cleanup(_forget(lambda m=marker: ssm.delete_parameter(Name=m), "ParameterNotFound"))

    twin_id = ssm.start_automation_execution(
        DocumentName=doc_name, Parameters={"HoldFor": ["PT1S"], "MarkerName": [twin_marker]}
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda eid=twin_id: _cancel_and_settle(ssm, eid))
    held_id = ssm.start_automation_execution(
        DocumentName=doc_name, Parameters={"HoldFor": ["PT15M"], "MarkerName": [held_marker]}
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda eid=held_id: _cancel_and_settle(ssm, eid))

    budget = min(150.0, _wait_budget(ctx, 90))
    twin = _until_status(ssm, twin_id, _FINISHED, budget)
    assert twin["AutomationExecutionStatus"] == "Success", (
        f"the uncancelled twin ended {twin['AutomationExecutionStatus']!r} "
        f"({twin.get('FailureMessage')!r}), expected 'Success'"
    )
    twin_value = _parameter_value(ssm, twin_marker)
    assert twin_value == "written-by-second-step", (
        f"the twin's second step left its marker as {twin_value!r}"
    )

    running = _until_status(ssm, held_id, ("InProgress",) + _FINISHED, budget)
    assert running["AutomationExecutionStatus"] == "InProgress", (
        f"the held execution reads {running['AutomationExecutionStatus']!r} before the cancel"
    )
    ssm.stop_automation_execution(AutomationExecutionId=held_id, Type="Cancel")

    ended = _until_status(ssm, held_id, _FINISHED, budget)
    assert ended["AutomationExecutionStatus"] == "Cancelled", (
        f"the cancelled execution ended {ended['AutomationExecutionStatus']!r}, "
        f"expected 'Cancelled'"
    )
    assert ended["ExecutionEndTime"] >= ended["ExecutionStartTime"], (
        f"end {ended['ExecutionEndTime']!r} precedes start {ended['ExecutionStartTime']!r}"
    )
    steps = _step_states(ssm, held_id)
    assert steps == {"hold": "Cancelled", "writeMarker": "Pending"}, (
        f"step statuses after the cancel were {steps!r}, expected hold Cancelled and "
        f"writeMarker Pending"
    )
    held_value = _parameter_value(ssm, held_marker)
    assert held_value is None, (
        f"the step that never ran wrote its marker anyway: {held_value!r}"
    )

    cancelled = ssm.describe_automation_executions(
        Filters=[
            {"Key": "DocumentNamePrefix", "Values": [doc_name]},
            {"Key": "ExecutionStatus", "Values": ["Cancelled"]},
        ]
    )["AutomationExecutionMetadataList"]
    listed = [e["AutomationExecutionId"] for e in cancelled]
    assert listed == [held_id], (
        f"the Cancelled filter returned {len(listed)} execution(s), held one included: "
        f"{held_id in listed}, twin included: {twin_id in listed}"
    )

    # Cancel is terminal: stopping again is accepted and changes neither run.
    ssm.stop_automation_execution(AutomationExecutionId=held_id, Type="Cancel")
    ssm.stop_automation_execution(AutomationExecutionId=twin_id, Type="Cancel")
    after = (
        _execution(ssm, held_id)["AutomationExecutionStatus"],
        _execution(ssm, twin_id)["AutomationExecutionStatus"],
        _step_states(ssm, held_id),
    )
    assert after == ("Cancelled", "Success", {"hold": "Cancelled", "writeMarker": "Pending"}), (
        f"a repeated stop changed the finished runs: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
