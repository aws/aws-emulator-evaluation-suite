"""start-child-open-workflow-id-rejected-until-closed."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-child-open-workflow-id-rejected-until-closed"
GROUP = "child-workflows"
SERVICES = ["swf"]

# SWF has no DeleteDomain: every run adopts this one domain, registering it only when absent.
_DOMAIN = "swf-behavior-shared"
_RUN_ID = re.compile(r"^[0-9A-Za-z+/=]{1,64}$")
_TOKEN = re.compile(r"^\S{1,1024}$")


def _domain(swf) -> None:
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


def _unregister(swf, wf_type: dict) -> None:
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


def _end(swf, workflow_id: str, run_id: str | None = None) -> None:
    """Terminate an open execution; a closed or absent one reads as unknown."""
    target = {"domain": _DOMAIN, "workflowId": workflow_id}
    if run_id:
        target["runId"] = run_id
    try:
        swf.terminate_workflow_execution(**target)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _next_decision(swf, ctx, task_list: str) -> dict:
    """Poll the parent's own task list until a decision task is handed out."""
    deadline = time.monotonic() + max(20.0, min(150.0, (ctx.time_left() or 900.0) - 60))
    while time.monotonic() < deadline:
        task = swf.poll_for_decision_task(domain=_DOMAIN, taskList={"name": task_list})
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no decision task arrived on {task_list!r}")


def _history(swf, ctx, execution: dict, done) -> list[dict]:
    """Read the whole history until ``done(events)`` holds."""
    deadline = time.monotonic() + max(20.0, min(120.0, (ctx.time_left() or 900.0) - 60))
    while True:
        events = [
            e
            for page in swf.get_paginator("get_workflow_execution_history").paginate(
                domain=_DOMAIN, execution=execution
            )
            for e in page["events"]
        ]
        if done(events):
            return events
        if time.monotonic() > deadline:
            raise AssertionError(f"history stopped at {[e['eventType'] for e in events]}")
        time.sleep(1)


def _until(ctx, read, ready):
    """Repeat ``read()`` until ``ready`` holds for its answer, which is returned."""
    deadline = time.monotonic() + max(15.0, min(60.0, (ctx.time_left() or 900.0) - 60))
    while True:
        got = read()
        if ready(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the awaited state never arrived; last read {got!r}")
        time.sleep(1)


def _of(events: list[dict], kind: str) -> list[dict]:
    return [e for e in events if e["eventType"] == kind]


def _start_child_decision(child_type: dict, child_id: str) -> list[dict]:
    return [{
        "decisionType": "StartChildWorkflowExecution",
        "startChildWorkflowExecutionDecisionAttributes": {
            "workflowType": child_type, "workflowId": child_id, "childPolicy": "TERMINATE",
            "tagList": ["orders"],
        },
    }]


def _open_runs(swf, workflow_id: str) -> list[str]:
    """Run ids of the open executions that carry ``workflow_id``."""
    pages = swf.get_paginator("list_open_workflow_executions").paginate(
        domain=_DOMAIN, startTimeFilter={"oldestDate": time.time() - 3600},
        executionFilter={"workflowId": workflow_id},
    )
    return [i["execution"]["runId"] for p in pages for i in p["executionInfos"]]


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A child started under the workflowId of an open execution fails WORKFLOW_ALREADY_RUNNING
    after its initiated event and starts nothing; once that execution closes, the same id starts.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_StartChildWorkflowExecutionFailedEventAttributes.html
    """
    # A decision poll may be held for 60 s; the client waits longer than that.
    swf = ctx.client("swf", config=Config(read_timeout=75))
    _domain(swf)
    parent_type = {"name": ctx.unique_name("swf-holder-type-"), "version": "1"}
    child_type = {"name": ctx.unique_name("swf-kid-type-"), "version": "1"}
    for wf_type in (parent_type, child_type):
        swf.register_workflow_type(
            domain=_DOMAIN, name=wf_type["name"], version=wf_type["version"],
            defaultTaskList={"name": ctx.unique_name("swf-deftl-")},
            defaultChildPolicy="TERMINATE", defaultTaskStartToCloseTimeout="60",
            defaultExecutionStartToCloseTimeout="600",
        )
        ctx.on_cleanup(lambda t=dict(wf_type): _unregister(swf, t))

    child_id = ctx.unique_name("swf-kid-")
    occupant_run = swf.start_workflow_execution(
        domain=_DOMAIN, workflowId=child_id, workflowType=child_type, tagList=["orders"]
    )["runId"]
    ctx.on_cleanup(lambda: _end(swf, child_id))
    assert _RUN_ID.match(occupant_run), f"runId {occupant_run!r} is not 1-64 base64 characters"

    parent_id = ctx.unique_name("swf-holder-")
    parent_list = ctx.unique_name("swf-htl-")
    parent_run = swf.start_workflow_execution(
        domain=_DOMAIN, workflowId=parent_id, workflowType=parent_type,
        taskList={"name": parent_list}, tagList=["orders"],
    )["runId"]
    ctx.on_cleanup(lambda: _end(swf, parent_id, parent_run))
    assert _RUN_ID.match(parent_run), f"runId {parent_run!r} is not 1-64 base64 characters"
    parent = {"workflowId": parent_id, "runId": parent_run}

    first = _next_decision(swf, ctx, parent_list)
    assert _TOKEN.match(first["taskToken"]), "the decision task token is not 1-1024 characters"
    assert first["workflowExecution"] == parent, f"decision for {first['workflowExecution']!r}"
    swf.respond_decision_task_completed(
        taskToken=first["taskToken"], decisions=_start_child_decision(child_type, child_id)
    )
    events = _history(
        swf, ctx, parent,
        lambda ev: bool(_of(ev, "StartChildWorkflowExecutionFailed")
                        or _of(ev, "ChildWorkflowExecutionStarted")),
    )
    assert not _of(events, "ChildWorkflowExecutionStarted"), (
        f"a second open execution under {child_id!r} was started: {[e['eventType'] for e in events]}"
    )
    initiated = _of(events, "StartChildWorkflowExecutionInitiated")
    assert len(initiated) == 1, f"{len(initiated)} initiated events, expected 1"
    failed = _of(events, "StartChildWorkflowExecutionFailed")[0]
    attrs = failed["startChildWorkflowExecutionFailedEventAttributes"]
    got = (attrs["cause"], attrs["workflowId"], attrs["workflowType"], attrs["initiatedEventId"])
    want = ("WORKFLOW_ALREADY_RUNNING", child_id, child_type, initiated[0]["eventId"])
    assert got == want, f"the failed event carries {got!r}, expected {want!r}"
    assert failed["eventId"] > initiated[0]["eventId"], "the failure precedes its initiated event"
    runs = _until(ctx, lambda: _open_runs(swf, child_id), lambda r: occupant_run in r)
    assert runs == [occupant_run], (
        f"{len(runs)} open runs under {child_id!r}, expected only the occupant's"
    )

    swf.terminate_workflow_execution(domain=_DOMAIN, workflowId=child_id, runId=occupant_run)
    gone = {"workflowId": child_id, "runId": occupant_run}
    info = _until(
        ctx, lambda: swf.describe_workflow_execution(domain=_DOMAIN, execution=gone)["executionInfo"],
        lambda i: i["executionStatus"] == "CLOSED",
    )
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "TERMINATED"), (
        f"the occupant reads {info['executionStatus']!r}/{info.get('closeStatus')!r}"
    )

    second = _next_decision(swf, ctx, parent_list)
    assert second["workflowExecution"] == parent, f"decision for {second['workflowExecution']!r}"
    swf.respond_decision_task_completed(
        taskToken=second["taskToken"], decisions=_start_child_decision(child_type, child_id)
    )
    events = _history(swf, ctx, parent, lambda ev: bool(_of(ev, "ChildWorkflowExecutionStarted")
                                                       or len(_of(ev, "StartChildWorkflowExecutionFailed")) > 1))
    assert len(_of(events, "StartChildWorkflowExecutionFailed")) == 1, (
        f"the restored start failed again: {[e['eventType'] for e in events]}"
    )
    child = _of(events, "ChildWorkflowExecutionStarted")[0][
        "childWorkflowExecutionStartedEventAttributes"]["workflowExecution"]
    assert child["workflowId"] == child_id and _RUN_ID.match(child["runId"]), (
        f"the started child is {child['workflowId']!r} with runId of length {len(child['runId'])}"
    )
    assert child["runId"] != occupant_run, "the started child reuses the terminated run's runId"
    kid = swf.describe_workflow_execution(domain=_DOMAIN, execution=child)["executionInfo"]
    assert (kid["executionStatus"], kid["parent"]) == ("OPEN", parent), (
        f"the child reads {kid['executionStatus']!r} with parent {kid.get('parent')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
