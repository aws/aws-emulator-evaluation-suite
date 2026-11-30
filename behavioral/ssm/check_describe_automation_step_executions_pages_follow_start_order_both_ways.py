"""describe-automation-step-executions-pages-follow-start-order-both-ways."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-automation-step-executions-pages-follow-start-order-both-ways"
GROUP = "pagination"
SERVICES = ["ssm"]

_STEPS = ["firstPause", "secondPause", "thirdPause", "fourthPause"]
_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
         "CompletedWithFailure", "Rejected"}


def _runbook() -> str:
    steps = [{"name": s, "action": "aws:sleep", "inputs": {"Duration": "PT1S"}} for s in _STEPS]
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Four one-second pauses, one after another.",
        "mainSteps": steps,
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


def _walk(ssm, exec_id: str, reverse: bool) -> tuple[list[str], list[int]]:
    """Step names one page of one entry at a time, and the size of each page."""
    names: list[str] = []
    sizes: list[int] = []
    token = None
    for _ in range(20):
        kwargs = {"AutomationExecutionId": exec_id, "MaxResults": 1, "ReverseOrder": reverse}
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_automation_step_executions(**kwargs)
        batch = page["StepExecutions"]
        names.extend(s["StepName"] for s in batch)
        sizes.append(len(batch))
        token = page.get("NextToken")
        if not token:
            return names, sizes
    raise AssertionError(f"still handed a NextToken after 20 pages; steps so far {names!r}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging a finished run's step executions one at a time lists each step once in start order,
    and ReverseOrder pages the same steps last-started first, both ending with no NextToken.
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-pgstep-")

    ssm.create_document(
        Name=doc, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    _until(lambda: ssm.describe_document(Name=doc)["Document"]["Status"],
           lambda s: s == "Active", _budget_s(ctx, 60.0), "an Active runbook")

    exec_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _settle(ctx, ssm, exec_id))
    final = _until(lambda: _status(ssm, exec_id), lambda s: s in _DONE,
                   _budget_s(ctx, 150.0), "a terminal status for the run")
    assert final == "Success", f"four pauses ended {final!r}, expected 'Success'"

    want_status = {s: "Success" for s in _STEPS}
    whole = _until(lambda: ssm.describe_automation_step_executions(AutomationExecutionId=exec_id),
                   lambda r: {s["StepName"]: s["StepStatus"] for s in r["StepExecutions"]}
                   == want_status,
                   _budget_s(ctx, 60.0), "all four steps listed with Success")
    assert "NextToken" not in whole, "an unpaged read of four steps still handed a NextToken"

    forward, sizes = _walk(ssm, exec_id, reverse=False)
    assert all(n <= 1 for n in sizes), f"MaxResults=1 returned pages of sizes {sizes!r}"
    assert forward == _STEPS, f"forward pages listed steps {forward!r}, expected {_STEPS!r}"

    backward, sizes = _walk(ssm, exec_id, reverse=True)
    assert all(n <= 1 for n in sizes), f"reverse MaxResults=1 returned page sizes {sizes!r}"
    assert backward == _STEPS[::-1], (
        f"ReverseOrder pages listed steps {backward!r}, expected {_STEPS[::-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
