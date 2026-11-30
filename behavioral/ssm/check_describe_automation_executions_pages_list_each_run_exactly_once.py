"""describe-automation-executions-pages-list-each-run-exactly-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-automation-executions-pages-list-each-run-exactly-once"
GROUP = "pagination"
SERVICES = ["ssm"]

_RUNS = 3
_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
         "CompletedWithFailure", "Rejected"}


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Pauses for one second and ends.",
        "mainSteps": [
            {"name": "pauseOnce", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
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


def _walk(ssm, doc: str, page_size: int | None) -> tuple[list[str], list[int]]:
    """Every execution id of ``doc`` in page order, and the size of each page."""
    ids: list[str] = []
    sizes: list[int] = []
    token = None
    for _ in range(25):
        kwargs = {"Filters": [{"Key": "DocumentNamePrefix", "Values": [doc]}]}
        if page_size is not None:
            kwargs["MaxResults"] = page_size
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_automation_executions(**kwargs)
        batch = page["AutomationExecutionMetadataList"]
        ids.extend(m["AutomationExecutionId"] for m in batch)
        sizes.append(len(batch))
        token = page.get("NextToken")
        if not token:
            return ids, sizes
    raise AssertionError(f"still handed a NextToken after 25 pages; ids so far {ids!r}")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging DescribeAutomationExecutions one entry at a time, NextToken to NextToken, lists every
    run of a runbook exactly once and ends on a page that carries no NextToken.
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-pgauto-")

    ssm.create_document(
        Name=doc, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    _until(lambda: ssm.describe_document(Name=doc)["Document"]["Status"],
           lambda s: s == "Active", _budget_s(ctx, 60.0), "an Active runbook")

    started: list[str] = []
    for _ in range(_RUNS):
        exec_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
        ctx.on_cleanup(lambda eid=exec_id: _settle(ctx, ssm, eid))
        started.append(exec_id)
    assert len(set(started)) == _RUNS, f"StartAutomationExecution reused an id: {started!r}"

    for exec_id in started:
        final = _until(lambda eid=exec_id: _status(ssm, eid), lambda s: s in _DONE,
                       _budget_s(ctx, 120.0), f"a terminal status for run {exec_id}")
        assert final == "Success", f"a one-step pause ended {final!r}, expected 'Success'"

    whole, _ = _until(lambda: _walk(ssm, doc, None), lambda r: set(r[0]) == set(started),
                      _budget_s(ctx, 90.0), "a listing of all three runs")
    assert len(whole) == _RUNS, f"an unpaged listing repeated a run: {len(whole)} entries"

    paged, sizes = _walk(ssm, doc, 1)
    assert all(n <= 1 for n in sizes), f"MaxResults=1 returned pages of sizes {sizes!r}"
    assert len(paged) == len(set(paged)), (
        f"a run appeared on more than one page: {len(paged)} entries, {len(set(paged))} distinct"
    )
    assert set(paged) == set(started), (
        f"the pages listed {len(set(paged) & set(started))} of the {_RUNS} runs started and "
        f"{len(set(paged) - set(started))} others"
    )
    assert sum(sizes) == _RUNS, f"pages held {sum(sizes)} entries in all, expected {_RUNS}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
