"""automation-parameter-outside-its-character-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-parameter-outside-its-character-bounds-rejected"
GROUP = "automation-parameters"
SERVICES = ["ssm"]

_MIN, _MAX = 2, 5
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
    """One String input bounded to 2..5 characters, and a one-second pause."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real bounded input",
        "parameters": {
            "Label": {"type": "String", "minChars": _MIN, "maxChars": _MAX,
                      "description": "a short label"},
        },
        "mainSteps": [{"name": "Hold", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
    })


def _finish(ssm, ctx, execution_id: str) -> dict:
    """The execution, polled until it reaches a terminal status."""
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


def _started(ssm, document: str) -> set[str]:
    ids = set()
    for page in ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [document]}]
    ):
        ids.update(
            row["AutomationExecutionId"]
            for row in page["AutomationExecutionMetadataList"]
            if row["DocumentName"] == document
        )
    return ids


def _cancel_unless_done(ssm, execution_id: str):
    def cancel() -> None:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]["AutomationExecutionStatus"]
        if status not in _TERMINAL:
            ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")

    return _teardown(cancel, "AutomationExecutionNotFoundException")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A runbook input declared with minChars 2 and maxChars 5 runs at 2 and at 5 characters and
    is refused at 1 and at 6 with the bound in the message, and a refused start runs nothing.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-syntax-data-elements-parameters.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-charbound-rb-")
    ssm.create_document(
        Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))

    controls = {}
    for value in ("a" * _MIN, "b" * _MAX):
        execution_id = ssm.start_automation_execution(
            DocumentName=name, Parameters={"Label": [value]}
        )["AutomationExecutionId"]
        ctx.on_cleanup(_cancel_unless_done(ssm, execution_id))
        controls[execution_id] = value

    for execution_id, value in controls.items():
        done = _finish(ssm, ctx, execution_id)
        assert done["AutomationExecutionStatus"] == "Success", (
            f"a {len(value)}-character Label ended {done['AutomationExecutionStatus']!r}, "
            "expected 'Success'"
        )
        assert done["Parameters"].get("Label") == [value], (
            f"the execution recorded Label {done['Parameters'].get('Label')!r}, expected [{value!r}]"
        )

    short = _refusal(lambda: ssm.start_automation_execution(
        DocumentName=name, Parameters={"Label": ["c" * (_MIN - 1)]}
    ))
    assert short == (
        "InvalidAutomationExecutionParametersException",
        f'Parameter "Label" values requires at least {_MIN} characters, got {_MIN - 1}.',
    ), f"a {_MIN - 1}-character Label was refused with {short!r}"

    long_ = _refusal(lambda: ssm.start_automation_execution(
        DocumentName=name, Parameters={"Label": ["d" * (_MAX + 1)]}
    ))
    assert long_ == (
        "InvalidAutomationExecutionParametersException",
        f'Parameter "Label" values requires at most {_MAX} characters, got {_MAX + 1}.',
    ), f"a {_MAX + 1}-character Label was refused with {long_!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else min(60.0, left - 30))
    while True:
        seen = _started(ssm, name)
        if set(controls) <= seen:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the runbook lists {len(seen)} execution(s), expected the {len(controls)} controls"
            )
        time.sleep(2)
    assert seen == set(controls), (
        f"the runbook lists {len(seen)} execution(s), expected only the {len(controls)} controls: "
        "a refused start must not create an execution"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
