"""request-cancel-activity-decision-records-cancel-requested."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-cancel-activity-decision-records-cancel-requested"
GROUP = "state-machine"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ensure_domain(swf) -> str:
    """The working domain, registered when missing (a domain cannot be deleted)."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real", "value": "swf"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _remove_type(swf, domain: str, kind: str, ref: dict) -> None:
    key = f"{kind}Type"
    try:
        getattr(swf, f"deprecate_{kind}_type")(domain=domain, **{key: ref})
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    _teardown(lambda: getattr(swf, f"delete_{kind}_type")(domain=domain, **{key: ref}),
              "UnknownResourceFault")()


def _decide(swf, domain: str, task_list: str, decisions: list[dict]) -> None:
    task = swf.poll_for_decision_task(domain=domain, taskList={"name": task_list})
    assert task.get("taskToken"), f"no decision task was delivered: {task!r}"
    swf.respond_decision_task_completed(taskToken=task["taskToken"], decisions=decisions)


def _by_type(swf, domain: str, execution: dict) -> dict[str, list[dict]]:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution=execution)
    out: dict[str, list[dict]] = {}
    for page in pages:
        for event in page["events"]:
            out.setdefault(event["eventType"], []).append(event)
    return out


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A RequestCancelActivityTask decision on a started activity records ActivityTaskCancelRequested,
    the worker's heartbeat then reports cancelRequested, and its cancel closes the activity as canceled.
    """
    swf = ctx.client("swf")
    domain = _ensure_domain(swf)
    decisions = ctx.unique_name("sim2real-swf-actcancel-dtl-")
    work = ctx.unique_name("sim2real-swf-actcancel-atl-")

    wf_type = {"name": ctx.unique_name("sim2real-swf-actcancel-wf-"), "version": "v1"}
    swf.register_workflow_type(domain=domain, **wf_type)
    ctx.on_cleanup(lambda r=dict(wf_type): _remove_type(swf, domain, "workflow", r))
    act_type = {"name": ctx.unique_name("sim2real-swf-actcancel-act-"), "version": "v1"}
    swf.register_activity_type(domain=domain, **act_type)
    ctx.on_cleanup(lambda r=dict(act_type): _remove_type(swf, domain, "activity", r))

    workflow_id = ctx.unique_name("sim2real-swf-actcancel-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList={"name": decisions},
        executionStartToCloseTimeout="900", taskStartToCloseTimeout="60", childPolicy="TERMINATE",
    )["runId"]
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id),
        "UnknownResourceFault"))
    execution = {"workflowId": workflow_id, "runId": run_id}

    _decide(swf, domain, decisions, [{
        "decisionType": "ScheduleActivityTask",
        "scheduleActivityTaskDecisionAttributes": {
            "activityType": act_type, "activityId": "resize", "taskList": {"name": work},
            "scheduleToCloseTimeout": "600", "scheduleToStartTimeout": "300",
            "startToCloseTimeout": "300", "heartbeatTimeout": "300",
        },
    }])
    task = swf.poll_for_activity_task(domain=domain, taskList={"name": work})
    token = task.get("taskToken")
    assert token and task.get("activityId") == "resize", f"activity not delivered: {task!r}"
    before = swf.record_activity_task_heartbeat(taskToken=token, details="working")
    assert before["cancelRequested"] is False, f"heartbeat before any cancel returned {before!r}"

    # A signal wakes the decider, which asks for the running activity to be canceled.
    swf.signal_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id,
                                  signalName="abort")
    _decide(swf, domain, decisions, [{
        "decisionType": "RequestCancelActivityTask",
        "requestCancelActivityTaskDecisionAttributes": {"activityId": "resize"},
    }])

    history = _by_type(swf, domain, execution)
    requested = history.get("ActivityTaskCancelRequested", [])
    assert len(requested) == 1, (
        f"expected one ActivityTaskCancelRequested event, history types are {sorted(history)!r}"
    )
    req = requested[0]["activityTaskCancelRequestedEventAttributes"]
    completed_ids = [e["eventId"] for e in history["DecisionTaskCompleted"]]
    got = (req["activityId"], req["decisionTaskCompletedEventId"])
    assert got == ("resize", completed_ids[-1]), (
        f"ActivityTaskCancelRequested carries {got!r}, expected ('resize', {completed_ids[-1]!r})"
    )
    assert "RequestCancelActivityTaskFailed" not in history, (
        f"the cancel request failed: {history['RequestCancelActivityTaskFailed']!r}"
    )
    open_acts = swf.describe_workflow_execution(
        domain=domain, execution=execution)["openCounts"]["openActivityTasks"]
    assert open_acts == 1, f"a cancel request alone closed the activity: openActivityTasks={open_acts!r}"

    after = swf.record_activity_task_heartbeat(taskToken=token, details="noticed")
    assert after["cancelRequested"] is True, f"heartbeat after the cancel request returned {after!r}"
    swf.respond_activity_task_canceled(taskToken=token, details="stopped early")

    history = _by_type(swf, domain, execution)
    canceled = [e["activityTaskCanceledEventAttributes"]
                for e in history.get("ActivityTaskCanceled", [])]
    assert len(canceled) == 1, f"expected one ActivityTaskCanceled event, got {canceled!r}"
    c = canceled[0]
    got = (c.get("details"), c.get("latestCancelRequestedEventId"), c["scheduledEventId"],
           c["startedEventId"])
    want = ("stopped early", requested[0]["eventId"],
            history["ActivityTaskScheduled"][0]["eventId"],
            history["ActivityTaskStarted"][0]["eventId"])
    assert got == want, f"ActivityTaskCanceled carries {got!r}, expected {want!r}"
    open_acts = swf.describe_workflow_execution(
        domain=domain, execution=execution)["openCounts"]["openActivityTasks"]
    assert open_acts == 0, f"openActivityTasks is {open_acts!r} after the cancel, expected 0"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
