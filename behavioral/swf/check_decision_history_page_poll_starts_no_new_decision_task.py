"""decision-history-page-poll-starts-no-new-decision-task."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "decision-history-page-poll-starts-no-new-decision-task"
GROUP = "decision-tasks"
SERVICES = ["swf"]

_PAGE_SIZE = 2
_SIGNAL_COUNT = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; anything but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_workflow_type(swf, domain: str, wf_type: dict) -> None:
    """Deprecate, then delete, the workflow type; a deprecated type is the only deletable one."""
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    swf.delete_workflow_type(domain=domain, workflowType=wf_type)


def _history(swf, domain: str, execution: dict) -> list:
    events, token = [], None
    while True:
        kwargs = {"nextPageToken": token} if token else {}
        page = swf.get_workflow_execution_history(domain=domain, execution=execution, **kwargs)
        events.extend(page["events"])
        token = page.get("nextPageToken")
        if not token:
            return events


def _pending_decisions(swf, domain: str, task_list: dict) -> int:
    return swf.count_pending_decision_tasks(domain=domain, taskList=task_list)["count"]


def _await_one_pending(ctx, swf, domain: str, task_list: dict) -> int:
    """Read the pending decision count until the queued task shows; returns the last count read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 120.0)))
    while True:
        count = _pending_decisions(swf, domain, task_list)
        if count == 1 or time.monotonic() > deadline:
            return count
        time.sleep(2)


def _shaped(value, what: str, longest: int) -> str:
    """``value`` asserted to be a string of 1 to ``longest`` characters, the model's bound."""
    assert isinstance(value, str) and 1 <= len(value) <= longest, (
        f"{what} was {value!r}, expected a string of 1 to {longest} characters"
    )
    return value


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Re-polling PollForDecisionTask with a nextPageToken only pages the history of the task already
    held: no second DecisionTaskStarted is recorded, nothing is queued, and the first token completes.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_PollForDecisionTask.html
    """
    # A decision poll may hold the connection for 60 s, so the socket must wait longer.
    swf = ctx.client("swf", config=Config(read_timeout=75, retries={"max_attempts": 2}))
    domain = ctx.unique_name("sim2real-swf-pgtask-")
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain), "UnknownResourceFault"))

    wf_type = {"name": ctx.unique_name("sim2real-pgtask-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=domain,
        defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
        **wf_type,
    )
    ctx.on_cleanup(
        _teardown(lambda: _retire_workflow_type(swf, domain, wf_type), "UnknownResourceFault")
    )

    task_list = {"name": ctx.unique_name("sim2real-pgtask-tl-")}
    workflow_id = ctx.unique_name("sim2real-pgtask-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList=task_list
    )["runId"]
    ctx.on_cleanup(
        _teardown(
            lambda: swf.terminate_workflow_execution(
                domain=domain, workflowId=workflow_id, runId=run_id
            ),
            "UnknownResourceFault",
        )
    )
    _shaped(run_id, "the started runId", 64)
    execution = {"workflowId": workflow_id, "runId": run_id}
    for n in range(_SIGNAL_COUNT):
        swf.signal_workflow_execution(
            domain=domain, workflowId=workflow_id, runId=run_id, signalName=f"step-{n}"
        )
    queued = _await_one_pending(ctx, swf, domain, task_list)
    assert queued == 1, (
        f"before any poll the task list counted {queued} pending decision tasks, expected 1"
    )

    first = swf.poll_for_decision_task(
        domain=domain, taskList=task_list, maximumPageSize=_PAGE_SIZE
    )
    token = _shaped(first.get("taskToken"), "the first decision task token", 1024)
    started_id = first["startedEventId"]
    assert first["workflowExecution"] == execution, (
        f"the decision task belongs to {first['workflowExecution']!r}, expected {execution!r}"
    )
    assert "nextPageToken" in first, (
        f"{_SIGNAL_COUNT} signals at page size {_PAGE_SIZE} gave no nextPageToken: {first!r}"
    )

    pages = [first]
    while "nextPageToken" in pages[-1] and len(pages) <= _SIGNAL_COUNT + 3:
        pages.append(
            swf.poll_for_decision_task(
                domain=domain,
                taskList=task_list,
                maximumPageSize=_PAGE_SIZE,
                nextPageToken=pages[-1]["nextPageToken"],
            )
        )
    assert "nextPageToken" not in pages[-1], f"the history was still paging after {len(pages)} polls"
    page_started = [p.get("startedEventId") for p in pages]
    assert page_started == [started_id] * len(pages), (
        f"pages reported startedEventId {page_started!r}, expected {started_id} on every page"
    )

    sizes = [len(p["events"]) for p in pages]
    assert all(0 < n <= _PAGE_SIZE for n in sizes), (
        f"page polls carried {sizes!r} events, expected between 1 and {_PAGE_SIZE} on each"
    )
    paged_ids = [e["eventId"] for p in pages for e in p["events"]]

    history = _history(swf, domain, execution)
    held_ids = [e["eventId"] for e in history if e["eventId"] <= started_id]
    assert paged_ids == held_ids, (
        f"the pages carried event ids {paged_ids!r}, the history up to the started event "
        f"holds {held_ids!r}"
    )
    started = [e["eventId"] for e in history if e["eventType"] == "DecisionTaskStarted"]
    assert started == [started_id], (
        f"after {len(pages) - 1} page polls DecisionTaskStarted events were {started!r}, "
        f"expected only {started_id}"
    )
    pending = _pending_decisions(swf, domain, task_list)
    assert pending == 0, f"{pending} decision task(s) were queued by the page polls, expected 0"

    swf.respond_decision_task_completed(
        taskToken=token,
        decisions=[
            {
                "decisionType": "CompleteWorkflowExecution",
                "completeWorkflowExecutionDecisionAttributes": {"result": "paged"},
            }
        ],
    )
    closed = _history(swf, domain, execution)
    completed = [
        e["decisionTaskCompletedEventAttributes"]["startedEventId"]
        for e in closed
        if e["eventType"] == "DecisionTaskCompleted"
    ]
    assert completed == [started_id], (
        f"DecisionTaskCompleted events point at started ids {completed!r}, expected [{started_id}]"
    )
    info = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "COMPLETED"), (
        f"the execution is {info['executionStatus']!r}/{info.get('closeStatus')!r}, "
        "expected CLOSED/COMPLETED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
