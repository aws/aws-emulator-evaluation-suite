"""automation-string-list-outside-its-item-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-string-list-outside-its-item-bounds-rejected"
GROUP = "automation-parameters"
SERVICES = ["ssm"]

_FEWEST, _MOST = 2, 3
_TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected StartAutomationExecution to be refused, it returned {result!r}")


def _runbook() -> str:
    """A StringList input that takes two or three items, and a one-second pause."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real bounded list",
        "parameters": {
            "Zones": {"type": "StringList", "minItems": _FEWEST, "maxItems": _MOST,
                      "description": "two or three zone labels"},
        },
        "mainSteps": [{"name": "Rest", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
    })


def _terminal(ssm, ctx, execution_id: str) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else min(180.0, left - 60))
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _TERMINAL:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution still {run['AutomationExecutionStatus']!r} at the deadline"
            )
        time.sleep(2)


def _executions_of(ssm, document: str) -> set[str]:
    found = set()
    for page in ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [document]}]
    ):
        for row in page["AutomationExecutionMetadataList"]:
            if row["DocumentName"] == document:
                found.add(row["AutomationExecutionId"])
    return found


def _stop_if_live(ssm, execution_id: str):
    def stop() -> None:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]["AutomationExecutionStatus"]
        if status not in _TERMINAL:
            ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")

    return _teardown(stop, "AutomationExecutionNotFoundException")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A runbook StringList declared with minItems 2 and maxItems 3 runs with 2 and with 3 items
    and is refused with 1 and with 4 items, each refusal naming the bound and starting nothing.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-syntax-data-elements-parameters.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-itembound-rb-")
    ssm.create_document(
        Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))

    lists = {"fewest": ["north", "south"], "most": ["north", "south", "east"]}
    accepted = {}
    for label, zones in lists.items():
        execution_id = ssm.start_automation_execution(
            DocumentName=name, Parameters={"Zones": zones}
        )["AutomationExecutionId"]
        ctx.on_cleanup(_stop_if_live(ssm, execution_id))
        accepted[execution_id] = zones

    for execution_id, zones in accepted.items():
        done = _terminal(ssm, ctx, execution_id)
        assert done["AutomationExecutionStatus"] == "Success", (
            f"a {len(zones)}-item Zones list ended {done['AutomationExecutionStatus']!r}, "
            "expected 'Success'"
        )
        assert done["Parameters"].get("Zones") == zones, (
            f"the execution recorded Zones {done['Parameters'].get('Zones')!r}, expected {zones!r}"
        )

    one = _refusal(lambda: ssm.start_automation_execution(
        DocumentName=name, Parameters={"Zones": ["north"]}
    ))
    assert one == (
        "InvalidAutomationExecutionParametersException",
        f'Parameter "Zones" requires at least {_FEWEST} items, got 1.',
    ), f"a one-item Zones list was refused with {one!r}"

    four = _refusal(lambda: ssm.start_automation_execution(
        DocumentName=name, Parameters={"Zones": ["north", "south", "east", "west"]}
    ))
    assert four == (
        "InvalidAutomationExecutionParametersException",
        f'Parameter "Zones" requires at most {_MOST} items, got 4.',
    ), f"a four-item Zones list was refused with {four!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else min(60.0, left - 30))
    while True:
        listed = _executions_of(ssm, name)
        if set(accepted) <= listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the runbook lists {len(listed)} execution(s), expected the {len(accepted)} accepted"
            )
        time.sleep(2)
    assert listed == set(accepted), (
        f"the runbook lists {len(listed)} execution(s), expected only the {len(accepted)} "
        "accepted ones: a refused start must not create an execution"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
