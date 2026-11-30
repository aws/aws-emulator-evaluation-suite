"""child-execution-timeout-reports-child-timed-out-to-parent."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "child-execution-timeout-reports-child-timed-out-to-parent"
GROUP = "child-workflows"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_CHILD_TIMEOUT_S = 10


# timing:real-time — workflow: 10 s https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-timeout-types.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A child execution that outlives its executionStartToCloseTimeout is closed TIMED_OUT by SWF,
    and the open parent's history records ChildWorkflowExecutionTimedOut(START_TO_CLOSE) for it.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-timeout-types.html
    """
    swf = ctx.client("swf", config=Config(read_timeout=75))
    domain = _adopt_domain(swf)
    parent_lane = ctx.unique_name("sim2real-swf-kidtime-plane-")
    child_lane = ctx.unique_name("sim2real-swf-kidtime-clane-")
    kind = {"name": ctx.unique_name("sim2real-swf-kidtime-type-"), "version": "v1"}
    swf.register_workflow_type(domain=domain, **kind)
    ctx.on_cleanup(lambda: _retire_workflow_type(swf, domain, kind))

    parent_id = ctx.unique_name("sim2real-swf-kidtime-parent-")
    parent_run = swf.start_workflow_execution(
        domain=domain, workflowId=parent_id, workflowType=kind, taskList={"name": parent_lane},
        executionStartToCloseTimeout="600", taskStartToCloseTimeout="120", childPolicy="TERMINATE",
    )["runId"]
    parent = {"workflowId": parent_id, "runId": parent_run}
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=parent_id,
                                                 runId=parent_run),
        "UnknownResourceFault"))

    child_id = ctx.unique_name("sim2real-swf-kidtime-child-")
    first = _take_decision_task(swf, domain, parent_lane)
    swf.respond_decision_task_completed(taskToken=first["taskToken"], decisions=[{
        "decisionType": "StartChildWorkflowExecution",
        "startChildWorkflowExecutionDecisionAttributes": {
            "workflowType": kind, "workflowId": child_id, "taskList": {"name": child_lane},
            "executionStartToCloseTimeout": str(_CHILD_TIMEOUT_S), "taskStartToCloseTimeout": "5",
            "childPolicy": "TERMINATE",
        },
    }])

    second = _take_decision_task(swf, domain, parent_lane)
    initiated = _one(second["events"], "StartChildWorkflowExecutionInitiated")
    started = _one(second["events"], "ChildWorkflowExecutionStarted")
    child = started["childWorkflowExecutionStartedEventAttributes"]["workflowExecution"]
    ctx.on_cleanup(_teardown(
        lambda run_id=child["runId"]: swf.terminate_workflow_execution(
            domain=domain, workflowId=child_id, runId=run_id),
        "UnknownResourceFault"))
    # The parent's decider answers with no decisions; nobody ever decides for the child.
    swf.respond_decision_task_completed(taskToken=second["taskToken"], decisions=[])

    timed_out = _poll(
        lambda: _events_of(swf, domain, parent, "ChildWorkflowExecutionTimedOut"),
        bool, what="ChildWorkflowExecutionTimedOut in the parent's history")
    assert len(timed_out) == 1, f"parent recorded {len(timed_out)!r} ChildWorkflowExecutionTimedOut events"
    attrs = timed_out[0]["childWorkflowExecutionTimedOutEventAttributes"]
    assert attrs["timeoutType"] == "START_TO_CLOSE", f"timeoutType was {attrs['timeoutType']!r}"
    assert attrs["workflowExecution"] == child, (
        f"timed-out event names {attrs['workflowExecution']!r}, expected the child {child!r}")
    assert attrs["workflowType"] == kind, f"timed-out event names type {attrs['workflowType']!r}"
    assert attrs["initiatedEventId"] == initiated["eventId"], (
        f"initiatedEventId {attrs['initiatedEventId']!r}, expected {initiated['eventId']!r}")
    assert attrs["startedEventId"] == started["eventId"], (
        f"startedEventId {attrs['startedEventId']!r}, expected {started['eventId']!r}")

    info = swf.describe_workflow_execution(domain=domain, execution=child)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "TIMED_OUT"), (
        f"child was {info['executionStatus']!r}/{info.get('closeStatus')!r}, expected CLOSED/TIMED_OUT")
    lived = (info["closeTimestamp"] - info["startTimestamp"]).total_seconds()
    # elapsed-bound: SWF must not close the child before its own start-to-close timeout elapses.
    assert lived >= _CHILD_TIMEOUT_S, (
        f"child closed {lived:.1f}s after it started, before its {_CHILD_TIMEOUT_S}s timeout")
    last = swf.get_workflow_execution_history(
        domain=domain, execution=child, reverseOrder=True, maximumPageSize=1)["events"][0]
    assert last["eventType"] == "WorkflowExecutionTimedOut", (
        f"child's last history event was {last['eventType']!r}")
    child_attrs = last["workflowExecutionTimedOutEventAttributes"]
    assert (child_attrs["timeoutType"], child_attrs["childPolicy"]) == ("START_TO_CLOSE", "TERMINATE"), (
        f"child's WorkflowExecutionTimedOut attributes were {child_attrs!r}")

    parent_info = swf.describe_workflow_execution(domain=domain, execution=parent)
    assert parent_info["executionInfo"]["executionStatus"] == "OPEN", (
        f"parent was {parent_info['executionInfo']['executionStatus']!r} after its child timed out")
    assert parent_info["openCounts"]["openChildWorkflowExecutions"] == 0, (
        f"parent counts {parent_info['openCounts']['openChildWorkflowExecutions']!r} open children")


def _one(events: list, event_type: str) -> dict:
    found = [e for e in events if e["eventType"] == event_type]
    assert len(found) == 1, (
        f"expected one {event_type}, history has {[e['eventType'] for e in events]!r}")
    return found[0]


def _events_of(swf, domain: str, execution: dict, event_type: str) -> list:
    """Every ``event_type`` event in ``execution``'s full history."""
    found, token = [], None
    while True:
        kwargs = {"nextPageToken": token} if token else {}
        page = swf.get_workflow_execution_history(domain=domain, execution=execution, **kwargs)
        found.extend(e for e in page["events"] if e["eventType"] == event_type)
        token = page.get("nextPageToken")
        if not token:
            return found


def _poll(read, done, *, what: str, budget_s: float = 120.0):
    """Read until ``done`` holds, at most every 2 s; raise naming ``what`` if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not appear within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _take_decision_task(swf, domain: str, lane: str) -> dict:
    """Long-poll ``lane`` until a decision task arrives, then gather every history page it carries."""
    for _ in range(4):
        task = swf.poll_for_decision_task(domain=domain, taskList={"name": lane})
        if task.get("taskToken"):
            break
    else:
        raise AssertionError(f"no decision task reached task list {lane!r} in four long polls")
    events = list(task["events"])
    token = task.get("nextPageToken")
    while token:
        page = swf.poll_for_decision_task(domain=domain, taskList={"name": lane}, nextPageToken=token)
        events.extend(page["events"])
        token = page.get("nextPageToken")
    task["events"] = events
    return task


def _adopt_domain(swf) -> str:
    """Register the long-lived workflow domain, or restore it if deprecated; SWF cannot delete one."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = "ABSENT"
    try:
        if status == "ABSENT":
            swf.register_domain(name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1",
                                tags=[{"key": "sim2real", "value": "swf-domain"}])
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # Another run registered or restored it in between.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _retire_workflow_type(swf, domain: str, kind: dict) -> None:
    """Deprecate, then delete, a workflow type this check registered."""
    swf.deprecate_workflow_type(domain=domain, workflowType=kind)
    _teardown(lambda: swf.delete_workflow_type(domain=domain, workflowType=kind),
              "UnknownResourceFault")()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
