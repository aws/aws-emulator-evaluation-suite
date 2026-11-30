"""start-child-unregistered-type-records-start-child-failed-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-child-unregistered-type-records-start-child-failed-rejected"
GROUP = "decisions"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A StartChildWorkflowExecution decision naming an unregistered workflow type records
    StartChildWorkflowExecutionFailed(WORKFLOW_TYPE_DOES_NOT_EXIST) and starts no child; the
    same decision with a registered type then starts the child under that workflow id.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_StartChildWorkflowExecutionFailedEventAttributes.html
    """
    swf = ctx.client("swf", config=Config(read_timeout=75))
    domain = _adopt_domain(swf)
    parent_lane = ctx.unique_name("sim2real-swf-kidfail-plane-")
    child_lane = ctx.unique_name("sim2real-swf-kidfail-clane-")
    registered = {"name": ctx.unique_name("sim2real-swf-kidfail-type-"), "version": "v1"}
    swf.register_workflow_type(domain=domain, **registered)
    ctx.on_cleanup(lambda: _retire_workflow_type(swf, domain, registered))
    phantom = {"name": ctx.unique_name("sim2real-swf-kidfail-ghost-"), "version": "v1"}

    parent_id = ctx.unique_name("sim2real-swf-kidfail-parent-")
    parent_run = swf.start_workflow_execution(
        domain=domain, workflowId=parent_id, workflowType=registered,
        taskList={"name": parent_lane}, executionStartToCloseTimeout="600",
        taskStartToCloseTimeout="120", childPolicy="TERMINATE",
    )["runId"]
    parent = {"workflowId": parent_id, "runId": parent_run}
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=parent_id,
                                                 runId=parent_run),
        "UnknownResourceFault"))
    child_id = ctx.unique_name("sim2real-swf-kidfail-child-")

    def start_child(workflow_type: dict) -> dict:
        return {
            "decisionType": "StartChildWorkflowExecution",
            "startChildWorkflowExecutionDecisionAttributes": {
                "workflowType": workflow_type, "workflowId": child_id,
                "taskList": {"name": child_lane}, "executionStartToCloseTimeout": "600",
                "taskStartToCloseTimeout": "120", "childPolicy": "TERMINATE",
                "control": "child-attempt",
            },
        }

    first = _take_decision_task(swf, domain, parent_lane)
    swf.respond_decision_task_completed(taskToken=first["taskToken"],
                                        decisions=[start_child(phantom)])

    second = _take_decision_task(swf, domain, parent_lane)
    fresh = [e for e in second["events"] if e["eventId"] > first["startedEventId"]]
    fresh_types = [e["eventType"] for e in fresh]
    assert "StartChildWorkflowExecutionFailed" in fresh_types, (
        f"no StartChildWorkflowExecutionFailed after the unregistered type; new events {fresh_types!r}")
    for unwanted in ("StartChildWorkflowExecutionInitiated", "ChildWorkflowExecutionStarted"):
        assert unwanted not in fresh_types, f"{unwanted} recorded for an unregistered type: {fresh_types!r}"
    completed = next(e for e in fresh if e["eventType"] == "DecisionTaskCompleted")
    failed = next(e for e in fresh if e["eventType"] == "StartChildWorkflowExecutionFailed")
    attrs = failed["startChildWorkflowExecutionFailedEventAttributes"]
    assert attrs["cause"] == "WORKFLOW_TYPE_DOES_NOT_EXIST", (
        f"StartChildWorkflowExecutionFailed.cause was {attrs['cause']!r}")
    assert attrs["workflowType"] == phantom, (
        f"failure names workflow type {attrs['workflowType']!r}, expected {phantom!r}")
    assert attrs["workflowId"] == child_id, (
        f"failure names workflow id {attrs['workflowId']!r}, expected {child_id!r}")
    assert attrs.get("control") == "child-attempt", f"failure carries control {attrs.get('control')!r}"
    assert attrs["decisionTaskCompletedEventId"] == completed["eventId"], (
        f"failure points at decision event {attrs['decisionTaskCompletedEventId']!r}, "
        f"expected {completed['eventId']!r}")

    # No child exists: the parent counts none open and no open run carries the child's id.
    counts = swf.describe_workflow_execution(domain=domain, execution=parent)["openCounts"]
    assert counts["openChildWorkflowExecutions"] == 0, (
        f"parent reports {counts['openChildWorkflowExecutions']!r} open children after the failure")
    window = {"oldestDate": first["events"][0]["eventTimestamp"]}
    absent = swf.count_open_workflow_executions(
        domain=domain, startTimeFilter=window, executionFilter={"workflowId": child_id})
    assert absent["count"] == 0, f"{absent['count']!r} open runs carry the child's workflow id"

    # Control: the identical decision with the registered type starts the child.
    swf.respond_decision_task_completed(taskToken=second["taskToken"],
                                        decisions=[start_child(registered)])
    third = _take_decision_task(swf, domain, parent_lane)
    started = [e for e in third["events"] if e["eventType"] == "ChildWorkflowExecutionStarted"]
    assert len(started) == 1, (
        f"expected one ChildWorkflowExecutionStarted, history has "
        f"{[e['eventType'] for e in third['events']]!r}")
    child = started[0]["childWorkflowExecutionStartedEventAttributes"]["workflowExecution"]
    ctx.on_cleanup(_teardown(
        lambda run_id=child["runId"]: swf.terminate_workflow_execution(
            domain=domain, workflowId=child_id, runId=run_id),
        "UnknownResourceFault"))
    assert child["workflowId"] == child_id, f"child started as {child['workflowId']!r}"
    info = swf.describe_workflow_execution(domain=domain, execution=child)["executionInfo"]
    assert info["executionStatus"] == "OPEN", f"child executionStatus {info['executionStatus']!r}"
    assert info.get("parent") == parent, f"child names parent {info.get('parent')!r}, expected {parent!r}"
    assert info["workflowType"] == registered, f"child workflow type {info['workflowType']!r}"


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
