"""describe-automation-executions-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-automation-executions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ssm"]

_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
         "CompletedWithFailure", "Rejected"}
# A token in the shape of an opaque cursor that no listing ever handed out.
_FORGED = base64.b64encode(b"cursor-the-service-never-issued-0001").decode()


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Pauses for one second and ends.",
        "mainSteps": [
            {"name": "shortPause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
        ],
    })


def _budget_s(ctx, want: float) -> float:
    """``want`` seconds, cut to what the runner still allows this check."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 20.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _until(read, ok, budget_s: float, what: str):
    """Poll ``read`` until ``ok`` holds of its answer; raise naming the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {last!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _status(ssm, exec_id: str) -> str:
    return ssm.get_automation_execution(AutomationExecutionId=exec_id)[
        "AutomationExecution"]["AutomationExecutionStatus"]


def _settle(ctx, ssm, exec_id: str) -> None:
    """Leave the run terminal before its runbook goes: stop it if it is still going."""
    if _status(ssm, exec_id) not in _DONE:
        ssm.stop_automation_execution(AutomationExecutionId=exec_id, Type="Cancel")
    _until(lambda: _status(ssm, exec_id), lambda s: s in _DONE, _budget_s(ctx, 40.0),
           f"a terminal status for run {exec_id}")


def _ids(page) -> list[str]:
    return [m["AutomationExecutionId"] for m in page["AutomationExecutionMetadataList"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeAutomationExecutions refuses a NextToken it never issued with InvalidNextToken,
    while the token its own first page returned, under the same filter, reaches the next run.
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-pgtok-")

    ssm.create_document(
        Name=doc, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    _until(lambda: ssm.describe_document(Name=doc)["Document"]["Status"],
           lambda s: s == "Active", _budget_s(ctx, 60.0), "an Active runbook")

    started = []
    for _ in range(2):
        exec_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
        ctx.on_cleanup(lambda eid=exec_id: _settle(ctx, ssm, eid))
        started.append(exec_id)
    for exec_id in started:
        _until(lambda eid=exec_id: _status(ssm, eid), lambda s: s in _DONE,
               _budget_s(ctx, 120.0), f"a terminal status for run {exec_id}")

    scope = [{"Key": "DocumentNamePrefix", "Values": [doc]}]
    _until(lambda: set(_ids(ssm.describe_automation_executions(Filters=scope))),
           lambda got: got == set(started), _budget_s(ctx, 90.0), "a listing of both runs")

    first = ssm.describe_automation_executions(Filters=scope, MaxResults=1)
    issued = first.get("NextToken")
    assert issued, f"a one-entry page of two runs handed no NextToken: {first!r}"
    assert issued != _FORGED, "the service issued the very token used as the forged one"

    got = _refusal(lambda: ssm.describe_automation_executions(
        Filters=scope, MaxResults=1, NextToken=_FORGED))
    # This operation's InvalidNextToken carries no message text.
    assert got == ("InvalidNextToken", ""), (
        f"a NextToken the service never issued was refused with {got!r}"
    )

    second = ssm.describe_automation_executions(Filters=scope, MaxResults=1, NextToken=issued)
    seen = _ids(first) + _ids(second)
    for _ in range(10):
        if not second.get("NextToken"):
            break
        second = ssm.describe_automation_executions(
            Filters=scope, MaxResults=1, NextToken=second["NextToken"])
        seen += _ids(second)
    assert sorted(seen) == sorted(started), (
        f"after the refusal the issued token led to {len(seen)} entries "
        f"({len(set(seen) & set(started))} of the 2 runs), expected each run once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
