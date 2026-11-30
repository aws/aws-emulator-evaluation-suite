"""request-cancel-completed-activity-fails-unknown-id."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-cancel-completed-activity-fails-unknown-id"
GROUP = "decisions"
SERVICES = ["swf"]

# SWF cannot delete a domain, so every run reuses one registered on first use.
_DOMAIN = "sim2real-swf-shared"
_VERSION = "v1"


def _ensure_domain(swf) -> str:
    """Register the reusable domain when it is missing and restore it when it is deprecated."""
    try:
        state = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        state = "ABSENT"
    try:
        if state == "ABSENT":
            swf.register_domain(name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1")
        elif state == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # Another run got there first; the domain is usable either way.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _drop_workflow_type(swf, wf_type: dict) -> None:
    try:
        swf.deprecate_workflow_type(domain=_DOMAIN, workflowType=wf_type)
        swf.delete_workflow_type(domain=_DOMAIN, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _drop_activity_type(swf, act_type: dict) -> None:
    try:
        swf.deprecate_activity_type(domain=_DOMAIN, activityType=act_type)
        swf.delete_activity_type(domain=_DOMAIN, activityType=act_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _terminate(swf, workflow_id: str, run_id: str) -> None:
    try:
        swf.terminate_workflow_execution(domain=_DOMAIN, workflowId=workflow_id, runId=run_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _decision_task(swf, task_list: str, budget_s: float) -> dict:
    """Long-poll ``task_list`` until a decision task arrives; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        task = swf.poll_for_decision_task(domain=_DOMAIN, taskList={"name": task_list})
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no decision task reached its task list within {budget_s:.0f}s")


def _events(swf, execution: dict) -> list:
    out, token = [], None
    while True:
        kw = {"nextPageToken": token} if token else {}
        page = swf.get_workflow_execution_history(domain=_DOMAIN, execution=execution, **kw)
        out.extend(page["events"])
        token = page.get("nextPageToken")
        if not token:
            return out


def _history_until(swf, execution: dict, done, budget_s: float) -> list:
    deadline = time.monotonic() + budget_s
    while True:
        events = _events(swf, execution)
        if done(events):
            return events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"history never settled; event types were {[e['eventType'] for e in events]!r}"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A RequestCancelActivityTask decision for an activity that already completed is recorded as
    RequestCancelActivityTaskFailed (ACTIVITY_ID_UNKNOWN), while the same decision for an activity
    still scheduled cancels it (ActivityTaskCancelRequested, then ActivityTaskCanceled).
    """
    swf = ctx.client("swf", config=Config(read_timeout=75))
    _ensure_domain(swf)

    wf_type = {"name": ctx.unique_name("sim2real-swf-cxltype-"), "version": _VERSION}
    swf.register_workflow_type(
        domain=_DOMAIN, name=wf_type["name"], version=_VERSION,
        defaultTaskStartToCloseTimeout="120", defaultExecutionStartToCloseTimeout="900",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _drop_workflow_type(swf, wf_type))
    act_type = {"name": ctx.unique_name("sim2real-swf-cxlact-"), "version": _VERSION}
    swf.register_activity_type(domain=_DOMAIN, name=act_type["name"], version=_VERSION)
    ctx.on_cleanup(lambda: _drop_activity_type(swf, act_type))

    decider_tl = ctx.unique_name("sim2real-swf-cxl-dtl-")
    worker_tl = ctx.unique_name("sim2real-swf-cxl-atl-")
    workflow_id = ctx.unique_name("sim2real-swf-cxl-")
    run_id = swf.start_workflow_execution(
        domain=_DOMAIN, workflowId=workflow_id, workflowType=wf_type,
        taskList={"name": decider_tl},
    )["runId"]
    ctx.on_cleanup(lambda: _terminate(swf, workflow_id, run_id))
    execution = {"workflowId": workflow_id, "runId": run_id}

    def schedule(activity_id: str) -> dict:
        return {"decisionType": "ScheduleActivityTask",
                "scheduleActivityTaskDecisionAttributes": {
                    "activityType": act_type, "activityId": activity_id,
                    "taskList": {"name": worker_tl}, "scheduleToCloseTimeout": "600",
                    "scheduleToStartTimeout": "600", "startToCloseTimeout": "300",
                    "heartbeatTimeout": "NONE"}}

    def cancel(activity_id: str) -> dict:
        return {"decisionType": "RequestCancelActivityTask",
                "requestCancelActivityTaskDecisionAttributes": {"activityId": activity_id}}

    wait = min(120.0, ctx.time_left() / 6)
    first = _decision_task(swf, decider_tl, wait)
    swf.respond_decision_task_completed(taskToken=first["taskToken"], decisions=[schedule("done-1")])

    work = swf.poll_for_activity_task(domain=_DOMAIN, taskList={"name": worker_tl})
    assert work.get("activityId") == "done-1", f"worker received activity {work.get('activityId')!r}"
    swf.respond_activity_task_completed(taskToken=work["taskToken"], result="finished")

    second = _decision_task(swf, decider_tl, wait)
    kinds = [e["eventType"] for e in second["events"]]
    assert "ActivityTaskCompleted" in kinds, f"second decision task history lacked the completion: {kinds!r}"
    swf.respond_decision_task_completed(taskToken=second["taskToken"],
                                        decisions=[cancel("done-1"), schedule("queued-2")])

    events = _history_until(
        swf, execution,
        lambda evs: any(e["eventType"] == "RequestCancelActivityTaskFailed" for e in evs),
        wait,
    )
    completed = [e["eventId"] for e in events if e["eventType"] == "DecisionTaskCompleted"]
    assert len(completed) == 2, f"expected two DecisionTaskCompleted events, saw {completed!r}"
    failed = [e["requestCancelActivityTaskFailedEventAttributes"] for e in events
              if e["eventType"] == "RequestCancelActivityTaskFailed"]
    assert len(failed) == 1, f"expected one RequestCancelActivityTaskFailed, got {failed!r}"
    assert (failed[0]["activityId"], failed[0]["cause"]) == ("done-1", "ACTIVITY_ID_UNKNOWN"), (
        f"RequestCancelActivityTaskFailed attributes were {failed[0]!r}"
    )
    assert failed[0]["decisionTaskCompletedEventId"] == completed[1], (
        f"the failure linked decision event {failed[0]['decisionTaskCompletedEventId']!r}, "
        f"expected {completed[1]!r}"
    )
    # The completed activity's outcome is untouched by the refused cancel.
    done = [e["activityTaskCompletedEventAttributes"] for e in events
            if e["eventType"] == "ActivityTaskCompleted"]
    assert [d["result"] for d in done] == ["finished"], f"completion events were {done!r}"
    assert not any(e["eventType"] == "ActivityTaskCancelRequested" for e in events), (
        "a cancel request was recorded for the completed activity"
    )
    queued = [e for e in events if e["eventType"] == "ActivityTaskScheduled"
              and e["activityTaskScheduledEventAttributes"]["activityId"] == "queued-2"]
    assert len(queued) == 1, f"the second activity was scheduled {len(queued)} time(s), expected once"

    # Positive control: cancelling the activity that is still scheduled succeeds.
    third = _decision_task(swf, decider_tl, wait)
    swf.respond_decision_task_completed(taskToken=third["taskToken"], decisions=[cancel("queued-2")])
    events = _history_until(
        swf, execution,
        lambda evs: any(e["eventType"] == "ActivityTaskCanceled" for e in evs),
        wait,
    )
    requested = [e["activityTaskCancelRequestedEventAttributes"] for e in events
                 if e["eventType"] == "ActivityTaskCancelRequested"]
    assert [r["activityId"] for r in requested] == ["queued-2"], f"cancel requests were {requested!r}"
    canceled = [e["activityTaskCanceledEventAttributes"] for e in events
                if e["eventType"] == "ActivityTaskCanceled"]
    assert len(canceled) == 1, f"expected one ActivityTaskCanceled, got {canceled!r}"
    assert canceled[0]["scheduledEventId"] == queued[0]["eventId"], (
        f"ActivityTaskCanceled named scheduledEventId {canceled[0]['scheduledEventId']!r}, "
        f"expected {queued[0]['eventId']!r}"
    )
    still_failed = [e for e in events if e["eventType"] == "RequestCancelActivityTaskFailed"]
    assert len(still_failed) == 1, f"the control cancel also failed: {len(still_failed)} failures"

    fourth = _decision_task(swf, decider_tl, wait)
    swf.respond_decision_task_completed(taskToken=fourth["taskToken"], decisions=[
        {"decisionType": "CompleteWorkflowExecution",
         "completeWorkflowExecutionDecisionAttributes": {"result": "closed"}}])
    info = swf.describe_workflow_execution(domain=_DOMAIN, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "COMPLETED"), (
        f"execution ended as {(info['executionStatus'], info.get('closeStatus'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
