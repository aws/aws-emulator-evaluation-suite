"""start-automation-reused-client-token-with-other-parameters-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-automation-reused-client-token-with-other-parameters-rejected"
GROUP = "automation-idempotency"
SERVICES = ["ssm"]

_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "Pauses for one second; its Label input only distinguishes requests.",
    "parameters": {"Label": {"type": "String"}},
    "mainSteps": [{"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
}
_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess", "CompletedWithFailure"}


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _left_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _await_end(ssm, execution_id: str, budget_s: float) -> dict:
    """The execution once it reaches a status no further step changes."""
    deadline = time.monotonic() + budget_s
    while True:
        execution = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]
        if execution["AutomationExecutionStatus"] in _ENDED:
            return execution
        assert time.monotonic() < deadline, (
            f"execution still {execution['AutomationExecutionStatus']!r} after {budget_s:.0f}s"
        )
        time.sleep(2)


def _executions_of(ssm, document: str) -> list[str]:
    ids: list[str] = []
    pages = ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [document]}]
    )
    for page in pages:
        ids.extend(
            e["AutomationExecutionId"]
            for e in page["AutomationExecutionMetadataList"]
            if e["DocumentName"] == document
        )
    return ids


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ClientToken already used to start an automation is refused when sent with other
    parameters, while the same token with the original parameters returns the same execution.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_StartAutomationExecution.html
    """
    ssm = ctx.client("ssm")
    runbook = ctx.unique_name("sim2real-token-runbook-")
    ssm.create_document(
        Name=runbook,
        DocumentType="Automation",
        DocumentFormat="JSON",
        Content=json.dumps(_RUNBOOK),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))

    token = str(uuid.uuid4())
    first = ssm.start_automation_execution(
        DocumentName=runbook, Parameters={"Label": ["first"]}, ClientToken=token
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _await_end(ssm, first, _left_s(ctx, 120.0)))
    assert len(first) == 36 and str(uuid.UUID(first)) == first, (
        f"the tokened execution was given id {first!r}, not a lowercase hyphenated UUID"
    )

    replay = ssm.start_automation_execution(
        DocumentName=runbook, Parameters={"Label": ["first"]}, ClientToken=token
    )["AutomationExecutionId"]
    assert replay == first, (
        f"repeating the identical request returned execution {replay!r}, not the original {first!r}"
    )

    code, message = _refusal(
        lambda: ssm.start_automation_execution(
            DocumentName=runbook, Parameters={"Label": ["second"]}, ClientToken=token
        )
    )
    assert code == "IdempotentParameterMismatch", (
        f"reusing the token with other parameters was refused as {code!r}"
    )
    head, tail = "Client Token ", " is already in use for another Automation execution"
    assert (
        message.startswith(head)
        and message.endswith(tail)
        and message[len(head) : len(message) - len(tail)] == token
    ), f"the mismatch message is {message.replace(token, '<token>')!r}, not naming the token in use"

    ended = _await_end(ssm, first, _left_s(ctx, 120.0))
    assert ended["Parameters"] == {"Label": ["first"]}, (
        f"the original execution carries parameters {ended['Parameters']!r}, not the first request's"
    )

    fresh = ssm.start_automation_execution(DocumentName=runbook, Parameters={"Label": ["second"]})[
        "AutomationExecutionId"
    ]
    ctx.on_cleanup(lambda: _await_end(ssm, fresh, _left_s(ctx, 120.0)))
    assert fresh != first, "a request without the token reused the tokened execution's id"
    second = _await_end(ssm, fresh, _left_s(ctx, 120.0))
    assert second["Parameters"] == {"Label": ["second"]}, (
        f"the untokened execution carries parameters {second['Parameters']!r}"
    )

    # The execution listing is eventually consistent, so it is read until both runs appear.
    deadline = time.monotonic() + _left_s(ctx, 60.0)
    seen = set(_executions_of(ssm, runbook))
    while seen != {first, fresh} and time.monotonic() < deadline:
        time.sleep(2)
        seen = set(_executions_of(ssm, runbook))
    assert seen == {first, fresh}, (
        f"the runbook has {len(seen)} execution(s); expected exactly the tokened one and the "
        "untokened one, with nothing started by the refused request"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
