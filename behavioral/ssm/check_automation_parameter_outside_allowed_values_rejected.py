"""automation-parameter-outside-allowed-values-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-parameter-outside-allowed-values-rejected"
GROUP = "automation"
SERVICES = ["ssm"]

_FACTORS = {"double": 2, "triple": 3}
_ENDED = {"Success", "Failed", "TimedOut", "Cancelled"}

_SCRIPT = (
    "def scale(events, context):\n"
    "    factors = {'double': 2, 'triple': 3}\n"
    "    product = int(events['seed']) * factors[events['mode']]\n"
    "    return {'product': str(product)}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Scales a seed by a named factor.",
        "parameters": {
            "Mode": {"type": "String", "allowedValues": sorted(_FACTORS)},
            "Seed": {"type": "String"},
        },
        "outputs": ["scale.Product"],
        "mainSteps": [
            {
                "name": "scale",
                "action": "aws:executeScript",
                "timeoutSeconds": 120,
                "inputs": {
                    "Runtime": "python3.11",
                    "Handler": "scale",
                    "Script": _SCRIPT,
                    "InputPayload": {"seed": "{{ Seed }}", "mode": "{{ Mode }}"},
                },
                "outputs": [{"Name": "Product", "Selector": "$.Payload.product", "Type": "String"}],
                "isEnd": True,
            }
        ],
    })


def _wait_document_active(ssm, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = ssm.describe_document(Name=name)["Document"]["Status"]
        if status == "Active":
            return
        assert status == "Creating", f"runbook {name!r} went to {status!r} instead of Active"
        assert time.monotonic() < deadline, f"runbook still {status!r} after {budget_s:.0f}s"
        time.sleep(2)


def _executions_of(ssm, document: str) -> list[str]:
    pages = ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [document]}]
    )
    return [e["AutomationExecutionId"] for p in pages
            for e in p["AutomationExecutionMetadataList"] if e["DocumentName"] == document]


def _settle(ssm, execution_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        execution = ssm.get_automation_execution(
            AutomationExecutionId=execution_id)["AutomationExecution"]
        if execution["AutomationExecutionStatus"] in _ENDED:
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(
                f"automation still {execution['AutomationExecutionStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _stop_and_settle(ssm, execution_id: str, budget_s: float) -> None:
    status = ssm.get_automation_execution(
        AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]
    if status not in _ENDED:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    _settle(ssm, execution_id, budget_s)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartAutomationExecution refuses a value outside a runbook parameter's allowedValues and
    starts nothing; an allowed value runs the script step to Success with its computed output.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")
    document = ctx.unique_name("sim2real-scalebook-")
    seed = int(uuid.uuid4().hex[:6], 16)

    ssm.create_document(Name=document, Content=_runbook(), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=document), "InvalidDocument"))
    _wait_document_active(ssm, document, _budget_s(ctx, 60.0))

    refused_mode = "quadruple"
    got = _refusal(lambda: ssm.start_automation_execution(
        DocumentName=document, Parameters={"Mode": [refused_mode], "Seed": [str(seed)]}
    ))
    allowed = ", ".join(sorted(_FACTORS))
    assert got == (
        "InvalidAutomationExecutionParametersException",
        f"Parameter \"Mode\" has value \"{refused_mode}\" not found in [{allowed}].",
    ), f"refusal of an unlisted Mode was {got!r}"
    assert _executions_of(ssm, document) == [], "the refused start left an automation execution"

    execution_id = ssm.start_automation_execution(
        DocumentName=document, Parameters={"Mode": ["triple"], "Seed": [str(seed)]}
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda eid=execution_id: _stop_and_settle(ssm, eid, _budget_s(ctx, 120.0)))

    execution = _settle(ssm, execution_id, _budget_s(ctx, 240.0))
    assert execution["AutomationExecutionStatus"] == "Success", (
        f"allowed Mode ended {execution['AutomationExecutionStatus']!r}: "
        f"{execution.get('FailureMessage')!r}"
    )
    steps = {s["StepName"]: s["StepStatus"] for s in execution["StepExecutions"]}
    assert steps == {"scale": "Success"}, f"step statuses were {steps!r}"
    product = execution.get("Outputs", {}).get("scale.Product")
    assert product == [str(seed * 3)], f"scale.Product was {product!r}, expected [{seed * 3!r}]"

    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    seen = _executions_of(ssm, document)
    while execution_id not in seen and time.monotonic() < deadline:
        time.sleep(2)
        seen = _executions_of(ssm, document)
    assert seen == [execution_id], (
        f"{len(seen)} execution(s) of the runbook are listed; only the allowed start should be"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
