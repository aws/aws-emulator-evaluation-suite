"""start-child-workflow-id-with-colon-or-slash-starts-child."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-child-workflow-id-with-colon-or-slash-starts-child"
GROUP = "child-workflows"
SERVICES = ["swf"]

# SWF has no DeleteDomain: every run adopts this one domain, registering it only when absent.
_DOMAIN = "swf-behavior-shared"
_RUN_ID = re.compile(r"^[0-9A-Za-z+/=]{1,64}$")
_TOKEN = re.compile(r"^\S{1,1024}$")


def _domain(swf) -> str:
    """Register the reused domain when it is missing and restore it when deprecated."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = "ABSENT"
    try:
        if status == "ABSENT":
            swf.register_domain(name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1")
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # Another run registered or restored the domain between the read and the write.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _drop_type(swf, wf_type: dict) -> None:
    """Deprecate, then delete, a workflow type this check registered."""
    try:
        swf.deprecate_workflow_type(domain=_DOMAIN, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    try:
        swf.delete_workflow_type(domain=_DOMAIN, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _terminate(swf, workflow_id: str, run_id: str | None = None) -> None:
    """Terminate an execution; an already closed or never started one reads as unknown."""
    args = {"domain": _DOMAIN, "workflowId": workflow_id}
    if run_id:
        args["runId"] = run_id
    try:
        swf.terminate_workflow_execution(**args)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _decision_task(swf, ctx, task_list: str) -> dict:
    """Poll until the decision task for the just-started parent arrives."""
    deadline = time.monotonic() + max(20.0, min(150.0, (ctx.time_left() or 900.0) - 60))
    while time.monotonic() < deadline:
        task = swf.poll_for_decision_task(domain=_DOMAIN, taskList={"name": task_list})
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no decision task reached task list {task_list!r}")


def _history_until(swf, ctx, execution: dict, wanted: set[str]) -> list[dict]:
    """Read the parent history until it holds one of ``wanted`` event types."""
    deadline = time.monotonic() + max(20.0, min(120.0, (ctx.time_left() or 900.0) - 60))
    while True:
        events = [
            e
            for page in swf.get_paginator("get_workflow_execution_history").paginate(
                domain=_DOMAIN, execution=execution
            )
            for e in page["events"]
        ]
        if wanted & {e["eventType"] for e in events}:
            return events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"parent history never held {sorted(wanted)}: {[e['eventType'] for e in events]}"
            )
        time.sleep(1)


def _start_child(swf, ctx, parent_type, child_type, child_id: str) -> None:
    """One parent run whose first decision starts a child under the id ``child_id``."""
    parent_id = ctx.unique_name("swf-parent-")
    # Each parent decides on its own task list, so an earlier parent's next task never answers.
    parent_list = ctx.unique_name("swf-ptl-")
    run_id = swf.start_workflow_execution(
        domain=_DOMAIN, workflowId=parent_id, workflowType=parent_type,
        taskList={"name": parent_list}, tagList=["orders"],
    )["runId"]
    ctx.on_cleanup(lambda w=parent_id, r=run_id: _terminate(swf, w, r))
    assert _RUN_ID.match(run_id), f"parent runId {run_id!r} is not 1-64 base64 characters"
    parent = {"workflowId": parent_id, "runId": run_id}
    ctx.on_cleanup(lambda w=child_id: _terminate(swf, w))

    task = _decision_task(swf, ctx, parent_list)
    assert _TOKEN.match(task["taskToken"]), "the decision task token is not 1-1024 characters"
    assert task["workflowExecution"] == parent, (
        f"the decision task is for {task['workflowExecution']!r}, expected the started parent"
    )
    answer = swf.respond_decision_task_completed(
        taskToken=task["taskToken"],
        decisions=[{
            "decisionType": "StartChildWorkflowExecution",
            "startChildWorkflowExecutionDecisionAttributes": {
                "workflowType": child_type,
                "workflowId": child_id,
                "childPolicy": "TERMINATE",
                "tagList": ["orders"],
            },
        }],
    )
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"RespondDecisionTaskCompleted answered HTTP {status}, expected 200"

    events = _history_until(
        swf, ctx, parent, {"ChildWorkflowExecutionStarted", "StartChildWorkflowExecutionFailed"}
    )
    kinds = [e["eventType"] for e in events]
    failed = [
        e["startChildWorkflowExecutionFailedEventAttributes"]
        for e in events
        if e["eventType"] == "StartChildWorkflowExecutionFailed"
    ]
    assert not failed, f"child id {child_id!r} was refused in the parent history: {failed!r}"
    assert "StartChildWorkflowExecutionInitiated" in kinds, (
        f"no StartChildWorkflowExecutionInitiated in the parent history: {kinds}"
    )
    initiated = kinds.index("StartChildWorkflowExecutionInitiated")
    started_at = kinds.index("ChildWorkflowExecutionStarted")
    assert initiated < started_at, f"the child started before it was initiated: {kinds}"
    init_attrs = events[initiated]["startChildWorkflowExecutionInitiatedEventAttributes"]
    assert init_attrs["workflowId"] == child_id, (
        f"the initiated event names child {init_attrs['workflowId']!r}, expected {child_id!r}"
    )
    started = events[started_at]["childWorkflowExecutionStartedEventAttributes"]
    child = started["workflowExecution"]
    assert child["workflowId"] == child_id, (
        f"the started child is {child['workflowId']!r}, expected {child_id!r}"
    )
    assert _RUN_ID.match(child["runId"]), f"child runId {child['runId']!r} is not base64"
    assert started["initiatedEventId"] == events[initiated]["eventId"], (
        f"the started event points at event {started['initiatedEventId']!r}, "
        f"expected the initiated event {events[initiated]['eventId']!r}"
    )

    info = swf.describe_workflow_execution(domain=_DOMAIN, execution=child)["executionInfo"]
    assert info["execution"] == child, (
        f"DescribeWorkflowExecution returned {info['execution']!r}, expected the started child"
    )
    assert info["workflowType"] == child_type, (
        f"the child's type reads {info['workflowType']!r}, expected {child_type!r}"
    )
    assert info["parent"] == parent, f"the child's parent reads {info.get('parent')!r}"
    assert info["executionStatus"] == "OPEN", (
        f"the child reads {info['executionStatus']!r}, expected OPEN"
    )


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A StartChildWorkflowExecution decision whose workflowId holds a colon or a slash is
    accepted: the parent records the child initiated and started, and the child is readable.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_StartChildWorkflowExecutionDecisionAttributes.html
    """
    # A decision poll may be held for 60 s; the client waits longer than that.
    swf = ctx.client("swf", config=Config(read_timeout=75))
    _domain(swf)
    type_list = ctx.unique_name("swf-ttl-")
    child_list = ctx.unique_name("swf-ctl-")
    parent_type = {"name": ctx.unique_name("swf-parent-type-"), "version": "1"}
    child_type = {"name": ctx.unique_name("swf-child-type-"), "version": "1"}
    for wf_type, task_list in ((parent_type, type_list), (child_type, child_list)):
        swf.register_workflow_type(
            domain=_DOMAIN, name=wf_type["name"], version=wf_type["version"],
            defaultTaskList={"name": task_list}, defaultChildPolicy="TERMINATE",
            defaultTaskStartToCloseTimeout="60", defaultExecutionStartToCloseTimeout="600",
        )
        ctx.on_cleanup(lambda t=dict(wf_type): _drop_type(swf, t))

    _start_child(swf, ctx, parent_type, child_type, ctx.unique_name("swf-c") + ":1")
    _start_child(swf, ctx, parent_type, child_type, ctx.unique_name("swf-a") + "/b")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
