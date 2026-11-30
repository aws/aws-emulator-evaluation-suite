"""continue-as-new-without-task-timeout-default-fails."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "continue-as-new-without-task-timeout-default-fails"
GROUP = "decisions"
SERVICES = ["swf"]

_POLL_CFG = Config(read_timeout=75, retries={"max_attempts": 2})


def _gone_ok(undo, *codes: str):
    """A teardown calling ``undo`` that tolerates only ``codes``, the already-gone answers."""

    def teardown() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return teardown


def _take_decision(swf, domain: str, task_list: str, budget_s: float = 150) -> str:
    """The token of the next decision task on ``task_list``."""
    deadline = time.monotonic() + budget_s
    for _ in range(6):
        token = swf.poll_for_decision_task(
            domain=domain, taskList={"name": task_list}, identity="timeout-decider"
        ).get("taskToken")
        if token:
            return token
        if time.monotonic() > deadline:
            break
    raise AssertionError(f"task list {task_list!r} handed out no decision task")


def _events_once(swf, domain: str, execution: dict, event_type: str, budget_s: float = 60):
    """Poll the run's full history until ``event_type`` is in it."""
    deadline = time.monotonic() + budget_s
    while True:
        events = [
            e
            for page in swf.get_paginator("get_workflow_execution_history").paginate(
                domain=domain, execution=execution
            )
            for e in page["events"]
        ]
        if any(e["eventType"] == event_type for e in events):
            return events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"history never held {event_type}: {[e['eventType'] for e in events]!r}"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a type registered with no default task start-to-close timeout, ContinueAsNew without
    taskStartToCloseTimeout fails with DEFAULT_TASK_START_TO_CLOSE_TIMEOUT_UNDEFINED; the run
    stays open, and the same decision carrying the timeout continues it with that value.
    """
    swf = ctx.client("swf", config=_POLL_CFG)
    domain = ctx.unique_name("sim2real-swf-tto-")
    task_list = ctx.unique_name("sim2real-tl-")
    wf_type = {"name": "sim2real-no-task-timeout", "version": "1"}

    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    # Domains cannot be deleted, only deprecated.
    ctx.on_cleanup(_gone_ok(lambda: swf.deprecate_domain(name=domain), "DomainDeprecatedFault"))

    # Every default but the task start-to-close timeout.
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultTaskList={"name": task_list},
        defaultExecutionStartToCloseTimeout="900",
        defaultChildPolicy="ABANDON",
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type),
            "TypeDeprecatedFault",
        )
    )
    registered = swf.describe_workflow_type(domain=domain, workflowType=wf_type)
    assert "defaultTaskStartToCloseTimeout" not in registered["configuration"], (
        f"type configuration unexpectedly holds a task timeout: {registered['configuration']!r}"
    )

    workflow_id = ctx.unique_name("sim2real-tto-")
    run_id = swf.start_workflow_execution(
        domain=domain,
        workflowId=workflow_id,
        workflowType=wf_type,
        taskStartToCloseTimeout="45",
    )["runId"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id),
            "UnknownResourceFault",
        )
    )
    first = {"workflowId": workflow_id, "runId": run_id}

    swf.respond_decision_task_completed(
        taskToken=_take_decision(swf, domain, task_list),
        decisions=[{
            "decisionType": "ContinueAsNewWorkflowExecution",
            "continueAsNewWorkflowExecutionDecisionAttributes": {"input": "next"},
        }],
    )
    events = _events_once(swf, domain, first, "ContinueAsNewWorkflowExecutionFailed")
    failures = [e for e in events if e["eventType"] == "ContinueAsNewWorkflowExecutionFailed"]
    assert len(failures) == 1, f"{len(failures)} ContinueAsNew failures recorded"
    cause = failures[0]["continueAsNewWorkflowExecutionFailedEventAttributes"]["cause"]
    assert cause == "DEFAULT_TASK_START_TO_CLOSE_TIMEOUT_UNDEFINED", f"cause was {cause!r}"
    assert not any(e["eventType"] == "WorkflowExecutionContinuedAsNew" for e in events), (
        "the run was continued although its decision failed"
    )
    status = swf.describe_workflow_execution(domain=domain, execution=first)["executionInfo"]
    assert status["executionStatus"] == "OPEN", f"run after the failed decision: {status!r}"

    # The legal neighbour: the identical decision carrying the timeout explicitly.
    swf.respond_decision_task_completed(
        taskToken=_take_decision(swf, domain, task_list),
        decisions=[{
            "decisionType": "ContinueAsNewWorkflowExecution",
            "continueAsNewWorkflowExecutionDecisionAttributes": {
                "input": "next",
                "taskStartToCloseTimeout": "30",
            },
        }],
    )
    events = _events_once(swf, domain, first, "WorkflowExecutionContinuedAsNew")
    moved = [e for e in events if e["eventType"] == "WorkflowExecutionContinuedAsNew"][0]
    moved_attrs = moved["workflowExecutionContinuedAsNewEventAttributes"]
    assert moved_attrs["taskStartToCloseTimeout"] == "30", (
        f"continued-as-new event carries timeout {moved_attrs.get('taskStartToCloseTimeout')!r}"
    )
    successor = {"workflowId": workflow_id, "runId": moved_attrs["newExecutionRunId"]}
    started = _events_once(swf, domain, successor, "WorkflowExecutionStarted")[0]
    sattrs = started["workflowExecutionStartedEventAttributes"]
    assert sattrs["taskStartToCloseTimeout"] == "30", (
        f"successor run started with task timeout {sattrs.get('taskStartToCloseTimeout')!r}"
    )
    assert sattrs.get("input") == "next", f"successor input {sattrs.get('input')!r}"
    closed = swf.describe_workflow_execution(domain=domain, execution=first)["executionInfo"]
    assert closed.get("closeStatus") == "CONTINUED_AS_NEW", f"first run: {closed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
