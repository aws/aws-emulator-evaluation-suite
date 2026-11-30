"""continue-as-new-to-unregistered-version-fails-in-history."""
from __future__ import annotations

import datetime
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "continue-as-new-to-unregistered-version-fails-in-history"
GROUP = "decisions"
SERVICES = ["swf"]

_LONG_POLL = Config(read_timeout=75, retries={"max_attempts": 2})


def _forgive(undo, *gone: str):
    """Wrap ``undo`` so only the named codes count as already gone; anything else raises."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _next_decision(swf, domain: str, task_list: str, budget_s: float) -> dict:
    """Long-poll the task list until a decision task arrives; raise if none does in time."""
    deadline = time.monotonic() + budget_s
    for _ in range(6):
        task = swf.poll_for_decision_task(
            domain=domain, taskList={"name": task_list}, identity="decider-one"
        )
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            break
    raise AssertionError(f"no decision task arrived on {task_list!r} within {budget_s:.0f}s")


def _history(swf, domain: str, execution: dict) -> list:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution=execution
    )
    return [event for page in pages for event in page["events"]]


def _history_with(swf, domain: str, execution: dict, event_type: str, budget_s: float = 60):
    """The run's history once it holds ``event_type``; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        events = _history(swf, domain, execution)
        if any(e["eventType"] == event_type for e in events):
            return events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{event_type} never appeared; history was {[e['eventType'] for e in events]!r}"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ContinueAsNew decision naming a workflow type version never registered is recorded as
    ContinueAsNewWorkflowExecutionFailed(WORKFLOW_TYPE_DOES_NOT_EXIST): the run stays open and
    a fresh decision task lets the same decision without the bad version continue the run.
    """
    swf = ctx.client("swf", config=_LONG_POLL)
    domain = ctx.unique_name("sim2real-swf-can-")
    task_list = ctx.unique_name("sim2real-tl-")
    wf_name = "sim2real-relay"

    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    # SWF offers no domain delete; deprecation is the terminal state.
    ctx.on_cleanup(_forgive(lambda: swf.deprecate_domain(name=domain), "DomainDeprecatedFault"))

    swf.register_workflow_type(
        domain=domain,
        name=wf_name,
        version="v1",
        defaultTaskList={"name": task_list},
        defaultTaskStartToCloseTimeout="60",
        defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
    )
    wf_type = {"name": wf_name, "version": "v1"}
    ctx.on_cleanup(
        _forgive(
            lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type),
            "TypeDeprecatedFault",
        )
    )

    workflow_id = ctx.unique_name("sim2real-relay-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, input="first-run"
    )["runId"]
    ctx.on_cleanup(
        _forgive(
            lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id),
            "UnknownResourceFault",
        )
    )
    first = {"workflowId": workflow_id, "runId": run_id}

    task = _next_decision(swf, domain, task_list, 150)
    swf.respond_decision_task_completed(
        taskToken=task["taskToken"],
        decisions=[{
            "decisionType": "ContinueAsNewWorkflowExecution",
            "continueAsNewWorkflowExecutionDecisionAttributes": {
                "workflowTypeVersion": "v-never-registered",
                "input": "second-run",
            },
        }],
    )

    events = _history_with(swf, domain, first, "ContinueAsNewWorkflowExecutionFailed")
    failed = [e for e in events if e["eventType"] == "ContinueAsNewWorkflowExecutionFailed"]
    assert len(failed) == 1, (
        f"expected one ContinueAsNewWorkflowExecutionFailed, history was "
        f"{[e['eventType'] for e in events]!r}"
    )
    attrs = failed[0]["continueAsNewWorkflowExecutionFailedEventAttributes"]
    assert attrs["cause"] == "WORKFLOW_TYPE_DOES_NOT_EXIST", f"cause was {attrs['cause']!r}"
    completed = [e for e in events if e["eventType"] == "DecisionTaskCompleted"]
    assert len(completed) == 1, f"expected one DecisionTaskCompleted, got {len(completed)}"
    assert attrs["decisionTaskCompletedEventId"] == completed[0]["eventId"], (
        f"failure names decision event {attrs['decisionTaskCompletedEventId']!r}, the "
        f"DecisionTaskCompleted is event {completed[0]['eventId']!r}"
    )
    assert any(
        e["eventType"] == "DecisionTaskScheduled" and e["eventId"] > failed[0]["eventId"]
        for e in events
    ), f"no decision task was scheduled after the failure: {[e['eventType'] for e in events]!r}"

    # Effect absent: the run is still open and no successor run was started.
    info = swf.describe_workflow_execution(domain=domain, execution=first)["executionInfo"]
    assert info["executionStatus"] == "OPEN", f"run status after the failed decision: {info!r}"
    # The window opens a second before the run's start, so timestamp precision never drops it;
    # the listing is re-read briefly, since it can trail the run's own description.
    oldest = info["startTimestamp"] - datetime.timedelta(seconds=1)
    deadline = time.monotonic() + 15
    while True:
        open_pages = swf.get_paginator("list_open_workflow_executions").paginate(
            domain=domain,
            startTimeFilter={"oldestDate": oldest},
            executionFilter={"workflowId": workflow_id},
        )
        open_runs = [x["execution"]["runId"] for p in open_pages for x in p["executionInfos"]]
        if open_runs or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert open_runs == [run_id], f"open runs of the workflow id: {len(open_runs)} {open_runs!r}"

    # Control: the same decision on the registered version continues the run.
    task = _next_decision(swf, domain, task_list, 150)
    swf.respond_decision_task_completed(
        taskToken=task["taskToken"],
        decisions=[{
            "decisionType": "ContinueAsNewWorkflowExecution",
            "continueAsNewWorkflowExecutionDecisionAttributes": {"input": "second-run"},
        }],
    )
    events = _history_with(swf, domain, first, "WorkflowExecutionContinuedAsNew")
    info = swf.describe_workflow_execution(domain=domain, execution=first)["executionInfo"]
    assert info["executionStatus"] == "CLOSED", f"first run after a valid continue: {info!r}"
    assert info.get("closeStatus") == "CONTINUED_AS_NEW", f"first run close: {info!r}"

    continued = [e for e in events if e["eventType"] == "WorkflowExecutionContinuedAsNew"]
    assert len(continued) == 1, f"history: {[e['eventType'] for e in events]!r}"
    new_run = continued[0]["workflowExecutionContinuedAsNewEventAttributes"]["newExecutionRunId"]
    assert new_run != run_id, "the continued run reused the first run id"

    successor = {"workflowId": workflow_id, "runId": new_run}
    started = _history_with(swf, domain, successor, "WorkflowExecutionStarted")[0]
    sattrs = started["workflowExecutionStartedEventAttributes"]
    assert started["eventType"] == "WorkflowExecutionStarted", started["eventType"]
    assert sattrs["workflowType"] == wf_type, f"successor type {sattrs['workflowType']!r}"
    assert sattrs.get("input") == "second-run", f"successor input {sattrs.get('input')!r}"
    assert sattrs.get("continuedExecutionRunId") == run_id, (
        "successor does not name the run it continued"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
