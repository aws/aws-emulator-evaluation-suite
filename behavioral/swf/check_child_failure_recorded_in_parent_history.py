"""child-failure-recorded-in-parent-history."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "child-failure-recorded-in-parent-history"
GROUP = "child-workflows"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_REASON = "inventory-unavailable"
_DETAILS = '{"sku": "A-17", "requested": 3, "on_hand": 0}'


def _domain(swf) -> str:
    """The account's long-lived workflow domain; SWF offers no way to delete a domain."""
    try:
        info = swf.describe_domain(name=_DOMAIN)["domainInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        info = None
    try:
        if info is None:
            swf.register_domain(
                name=_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real:infra", "value": "swf-shared"}],
            )
        elif info["status"] == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # Another caller registered or restored it between the read and the write.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _retire_type(swf, domain: str, wf_type: dict) -> None:
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    try:
        swf.delete_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _terminate(swf, domain: str, workflow_id: str) -> None:
    try:
        swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _next_decision(ctx, swf, domain: str, task_list: str) -> dict:
    """The next decision task on ``task_list``; each long poll returns empty after 60 s."""
    while ctx.time_left() > 70:
        task = swf.poll_for_decision_task(domain=domain, taskList={"name": task_list})
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no decision task arrived on task list {task_list!r}")


def _history(swf, domain: str, workflow_id: str, run_id: str) -> list[dict]:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution={"workflowId": workflow_id, "runId": run_id}
    )
    return [event for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A child execution its decider fails surfaces in the parent's history as one
    ChildWorkflowExecutionFailed event carrying the child's run, reason and details.
    """
    swf = ctx.client("swf")
    domain = _domain(swf)
    parent_tasks = ctx.unique_name("sim2real-cwf-parent-tl-")
    child_tasks = ctx.unique_name("sim2real-cwf-child-tl-")
    wf_type = {"name": ctx.unique_name("sim2real-cwf-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultTaskStartToCloseTimeout="30",
        defaultExecutionStartToCloseTimeout="300",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _retire_type(swf, domain, wf_type))

    parent_id = ctx.unique_name("sim2real-cwf-parent-")
    parent_run = swf.start_workflow_execution(
        domain=domain, workflowId=parent_id, workflowType=wf_type, taskList={"name": parent_tasks}
    )["runId"]
    ctx.on_cleanup(lambda: _terminate(swf, domain, parent_id))

    child_id = ctx.unique_name("sim2real-cwf-child-")
    first = _next_decision(ctx, swf, domain, parent_tasks)
    ctx.on_cleanup(lambda: _terminate(swf, domain, child_id))
    swf.respond_decision_task_completed(
        taskToken=first["taskToken"],
        decisions=[
            {
                "decisionType": "StartChildWorkflowExecution",
                "startChildWorkflowExecutionDecisionAttributes": {
                    "workflowType": wf_type,
                    "workflowId": child_id,
                    "taskList": {"name": child_tasks},
                    "input": "reserve 3 of A-17",
                },
            }
        ],
    )

    child_task = _next_decision(ctx, swf, domain, child_tasks)
    child_run = child_task["workflowExecution"]["runId"]
    assert child_task["workflowExecution"]["workflowId"] == child_id, (
        f"the child task list served workflow id {child_task['workflowExecution']['workflowId']!r}"
    )
    swf.respond_decision_task_completed(
        taskToken=child_task["taskToken"],
        decisions=[
            {
                "decisionType": "FailWorkflowExecution",
                "failWorkflowExecutionDecisionAttributes": {"reason": _REASON, "details": _DETAILS},
            }
        ],
    )

    # The parent's decider sees the child start and its failure, in as many tasks as the service
    # splits them into; _next_decision raises once the check's time runs out.
    while True:
        task = _next_decision(ctx, swf, domain, parent_tasks)
        seen = {e["eventType"] for e in task["events"]}
        if "ChildWorkflowExecutionFailed" in seen:
            break
        swf.respond_decision_task_completed(taskToken=task["taskToken"], decisions=[])
    swf.respond_decision_task_completed(
        taskToken=task["taskToken"],
        decisions=[
            {
                "decisionType": "CompleteWorkflowExecution",
                "completeWorkflowExecutionDecisionAttributes": {"result": "child failed"},
            }
        ],
    )

    events = _history(swf, domain, parent_id, parent_run)
    by_id = {e["eventId"]: e for e in events}
    failed = [e for e in events if e["eventType"] == "ChildWorkflowExecutionFailed"]
    assert len(failed) == 1, f"the parent history holds {len(failed)} ChildWorkflowExecutionFailed events"
    attrs = failed[0]["childWorkflowExecutionFailedEventAttributes"]
    assert attrs["workflowExecution"] == {"workflowId": child_id, "runId": child_run}, (
        f"the failure names execution {attrs['workflowExecution']!r}, not the child run"
    )
    assert attrs["workflowType"] == wf_type, f"the failure names type {attrs['workflowType']!r}"
    assert (attrs.get("reason"), attrs.get("details")) == (_REASON, _DETAILS), (
        f"the failure carries reason/details {(attrs.get('reason'), attrs.get('details'))!r}"
    )
    initiated = by_id[attrs["initiatedEventId"]]
    started = by_id[attrs["startedEventId"]]
    assert initiated["eventType"] == "StartChildWorkflowExecutionInitiated", (
        f"initiatedEventId points at a {initiated['eventType']!r} event"
    )
    assert started["eventType"] == "ChildWorkflowExecutionStarted", (
        f"startedEventId points at a {started['eventType']!r} event"
    )
    assert initiated["eventId"] < started["eventId"] < failed[0]["eventId"], (
        f"event ids out of order: initiated {initiated['eventId']}, started {started['eventId']}, "
        f"failed {failed[0]['eventId']}"
    )
    assert events[-1]["eventType"] == "WorkflowExecutionCompleted", (
        f"the parent history ends with {events[-1]['eventType']!r}"
    )

    child_events = _history(swf, domain, child_id, child_run)
    last = child_events[-1]
    assert last["eventType"] == "WorkflowExecutionFailed", (
        f"the child history ends with {last['eventType']!r}"
    )
    child_attrs = last["workflowExecutionFailedEventAttributes"]
    assert (child_attrs.get("reason"), child_attrs.get("details")) == (_REASON, _DETAILS), (
        f"the child's own failure carries {(child_attrs.get('reason'), child_attrs.get('details'))!r}"
    )
    child_info = swf.describe_workflow_execution(
        domain=domain, execution={"workflowId": child_id, "runId": child_run}
    )["executionInfo"]
    assert child_info.get("closeStatus") == "FAILED", (
        f"the child execution's closeStatus is {child_info.get('closeStatus')!r}"
    )
    assert child_info.get("parent") == {"workflowId": parent_id, "runId": parent_run}, (
        f"the child names parent {child_info.get('parent')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
