"""poll-for-decision-task-lists-signals-in-send-order."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "poll-for-decision-task-lists-signals-in-send-order"
GROUP = "decision-history"
SERVICES = ["swf"]

_PAYLOADS = ("alpha-1", "bravo-2", "charlie-3")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_type(swf, domain: str, wf_type: dict) -> None:
    """Deprecate, then delete, the workflow type the check registered."""
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    swf.delete_workflow_type(domain=domain, workflowType=wf_type)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Signals recorded just before a decider polls appear in its decision task, after the start
    and scheduling events, in the order they were sent, with event ids counting up by one.
    """
    # A decision poll is a long poll held open up to 60 s, so the socket waits longer.
    swf = ctx.client("swf", config=Config(read_timeout=75))
    domain = ctx.unique_name("sim2real-swf-sigord-")
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain), "UnknownResourceFault"))

    wf_type = {"name": ctx.unique_name("sim2real-sigord-wf-"), "version": "v1"}
    swf.register_workflow_type(domain=domain, **wf_type)
    ctx.on_cleanup(_teardown(lambda: _drop_type(swf, domain, wf_type), "UnknownResourceFault"))

    task_list = ctx.unique_name("sim2real-sigord-tl-")
    workflow_id = ctx.unique_name("sim2real-sigord-run-")
    run_id = swf.start_workflow_execution(
        domain=domain,
        workflowId=workflow_id,
        workflowType=wf_type,
        taskList={"name": task_list},
        executionStartToCloseTimeout="600",
        taskStartToCloseTimeout="120",
        childPolicy="TERMINATE",
    )["runId"]
    execution = {"workflowId": workflow_id, "runId": run_id}
    ctx.on_cleanup(
        _teardown(
            lambda: swf.terminate_workflow_execution(
                domain=domain, workflowId=workflow_id, runId=run_id
            ),
            "UnknownResourceFault",
        )
    )

    for payload in _PAYLOADS:
        swf.signal_workflow_execution(
            domain=domain, workflowId=workflow_id, runId=run_id,
            signalName="step", input=payload,
        )

    task = swf.poll_for_decision_task(
        domain=domain, taskList={"name": task_list}, identity="sigord-decider"
    )
    assert task.get("taskToken"), f"the poll returned no decision task: {task!r}"
    assert task["workflowExecution"] == execution, (
        f"decision task belongs to {task['workflowExecution']!r}, expected the started execution"
    )
    assert "nextPageToken" not in task, (
        f"six events fit one default page, yet a nextPageToken came back: {task['nextPageToken']!r}"
    )
    events = task["events"]
    kinds = [e["eventType"] for e in events]
    want = (
        ["WorkflowExecutionStarted", "DecisionTaskScheduled"]
        + ["WorkflowExecutionSignaled"] * len(_PAYLOADS)
        + ["DecisionTaskStarted"]
    )
    assert kinds == want, f"decision task events were {kinds!r}, expected {want!r}"
    ids = [e["eventId"] for e in events]
    assert ids == list(range(1, len(want) + 1)), f"event ids were {ids!r}, expected 1..{len(want)}"
    inputs = [
        e["workflowExecutionSignaledEventAttributes"].get("input")
        for e in events
        if e["eventType"] == "WorkflowExecutionSignaled"
    ]
    assert inputs == list(_PAYLOADS), f"signal inputs arrived as {inputs!r}, sent {list(_PAYLOADS)!r}"
    assert task["startedEventId"] == ids[-1], (
        f"startedEventId {task['startedEventId']!r} is not the DecisionTaskStarted event {ids[-1]!r}"
    )
    stamps = [e["eventTimestamp"] for e in events]
    assert stamps == sorted(stamps), f"event timestamps are not ascending: {stamps!r}"

    swf.respond_decision_task_completed(
        taskToken=task["taskToken"],
        decisions=[
            {
                "decisionType": "CompleteWorkflowExecution",
                "completeWorkflowExecutionDecisionAttributes": {"result": "ordered"},
            }
        ],
    )
    closed = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert (closed["executionStatus"], closed.get("closeStatus")) == ("CLOSED", "COMPLETED"), (
        f"after the decider completed it, the execution is "
        f"{closed['executionStatus']!r}/{closed.get('closeStatus')!r}, expected CLOSED/COMPLETED"
    )
    history = swf.get_workflow_execution_history(domain=domain, execution=execution)["events"]
    recorded = [e["eventType"] for e in history[: len(want)]]
    assert recorded == want, (
        f"the execution history opens with {recorded!r}, not the decision task's events {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
