"""automation-runs-the-requested-runbook-version-and-follows-the-default."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-runs-the-requested-runbook-version-and-follows-the-default"
GROUP = "automation-versions"
SERVICES = ["ssm"]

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


def _edition(step: str) -> str:
    """A runbook whose only step is named ``step``, so a run shows which version it executed."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real versioned runbook",
        "mainSteps": [{"name": step, "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
    })


def _halt_if_live(ssm, execution_id: str):
    def halt() -> None:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]["AutomationExecutionStatus"]
        if status not in _TERMINAL:
            ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")

    return _teardown(halt, "AutomationExecutionNotFoundException")


def _ran(ssm, ctx, execution_id: str) -> tuple[str, str, list[str]]:
    """``(status, document version, step names)`` once the execution is terminal."""
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else min(180.0, left - 60))
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution still {run['AutomationExecutionStatus']!r} at the deadline"
            )
        time.sleep(2)
    steps = []
    for page in ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=execution_id
    ):
        steps.extend(s["StepName"] for s in page["StepExecutions"])
    return run["AutomationExecutionStatus"], run["DocumentVersion"], steps


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An automation runs the runbook version it names, $LATEST runs the newest, and an unpinned
    start runs the default version, following it when the default moves.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_StartAutomationExecution.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-editions-rb-")
    ssm.create_document(
        Name=name, Content=_edition("FirstEdition"), DocumentType="Automation",
        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    second = ssm.update_document(
        Name=name, Content=_edition("SecondEdition"), DocumentVersion="$LATEST",
        DocumentFormat="JSON",
    )["DocumentDescription"]
    assert (second["DocumentVersion"], second["DefaultVersion"]) == ("2", "1"), (
        f"the update reported version {second['DocumentVersion']!r} with default "
        f"{second['DefaultVersion']!r}, expected '2' with the default still '1'"
    )

    def start(**version) -> str:
        execution_id = ssm.start_automation_execution(DocumentName=name, **version)[
            "AutomationExecutionId"
        ]
        ctx.on_cleanup(_halt_if_live(ssm, execution_id))
        return execution_id

    before = {
        "unpinned": (start(), ("Success", "1", ["FirstEdition"])),
        "$LATEST": (start(DocumentVersion="$LATEST"), ("Success", "2", ["SecondEdition"])),
        "2": (start(DocumentVersion="2"), ("Success", "2", ["SecondEdition"])),
    }
    for label, (execution_id, expected) in before.items():
        got = _ran(ssm, ctx, execution_id)
        assert got == expected, (
            f"a {label} start with default version 1 ran {got!r} (status, version, steps), "
            f"expected {expected!r}"
        )

    moved = ssm.update_document_default_version(Name=name, DocumentVersion="2")["Description"]
    assert moved["DefaultVersion"] == "2", f"the default moved to {moved['DefaultVersion']!r}"

    after = {
        "unpinned": (start(), ("Success", "2", ["SecondEdition"])),
        "1": (start(DocumentVersion="1"), ("Success", "1", ["FirstEdition"])),
    }
    for label, (execution_id, expected) in after.items():
        got = _ran(ssm, ctx, execution_id)
        assert got == expected, (
            f"a {label} start with default version 2 ran {got!r} (status, version, steps), "
            f"expected {expected!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
