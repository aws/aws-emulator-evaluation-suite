"""activity-task-failure-schedules-decision-with-reason-and-details."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-task-failure-schedules-decision-with-reason-and-details"
GROUP = "activity-tasks"
SERVICES = ["swf"]

_ACTIVITY_ID = "charge-card"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; anything but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire(deprecate, delete, deprecated_code: str) -> None:
    """Deprecate a type (tolerating one already deprecated), then delete it."""
    try:
        deprecate()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != deprecated_code:
            raise
    delete()


def _schedule(activity_type: dict, task_list: dict, payload: str) -> dict:
    return {
        "decisionType": "ScheduleActivityTask",
        "scheduleActivityTaskDecisionAttributes": {
            "activityType": activity_type,
            "activityId": _ACTIVITY_ID,
            "input": payload,
            "taskList": task_list,
            "scheduleToCloseTimeout": "300",
            "scheduleToStartTimeout": "120",
            "startToCloseTimeout": "120",
            "heartbeatTimeout": "NONE",
        },
    }


def _shaped(value, what: str, longest: int) -> str:
    """``value`` asserted to be a string of 1 to ``longest`` characters, the model's bound."""
    assert isinstance(value, str) and 1 <= len(value) <= longest, (
        f"{what} was {value!r}, expected a string of 1 to {longest} characters"
    )
    return value


def _full_events(swf, domain: str, task_list: dict, first: dict) -> list:
    """Every history event of the decision task ``first``, following its page tokens."""
    events, page = list(first["events"]), first
    while page.get("nextPageToken"):
        page = swf.poll_for_decision_task(
            domain=domain, taskList=task_list, nextPageToken=page["nextPageToken"]
        )
        events.extend(page["events"])
    return events


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A RespondActivityTaskFailed schedules a decision task whose history carries an ActivityTaskFailed
    with the worker's reason and details linked to its scheduled and started events; the run stays open
    so the decider's retry of the activity can complete it.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dg-develop-activity.html
    """
    # Decision and activity polls may hold the connection for 60 s.
    swf = ctx.client("swf", config=Config(read_timeout=75, retries={"max_attempts": 2}))
    domain = ctx.unique_name("sim2real-swf-actfail-")
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain), "UnknownResourceFault"))

    wf_type = {"name": ctx.unique_name("sim2real-actfail-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=domain,
        defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="900",
        defaultChildPolicy="TERMINATE",
        **wf_type,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _retire(
                lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type),
                lambda: swf.delete_workflow_type(domain=domain, workflowType=wf_type),
                "TypeDeprecatedFault",
            ),
            "UnknownResourceFault",
        )
    )
    act_type = {"name": ctx.unique_name("sim2real-actfail-act-"), "version": "1"}
    swf.register_activity_type(domain=domain, **act_type)
    ctx.on_cleanup(
        _teardown(
            lambda: _retire(
                lambda: swf.deprecate_activity_type(domain=domain, activityType=act_type),
                lambda: swf.delete_activity_type(domain=domain, activityType=act_type),
                "TypeDeprecatedFault",
            ),
            "UnknownResourceFault",
        )
    )

    decider_list = {"name": ctx.unique_name("sim2real-actfail-dl-")}
    worker_list = {"name": ctx.unique_name("sim2real-actfail-wl-")}
    workflow_id = ctx.unique_name("sim2real-actfail-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList=decider_list
    )["runId"]
    ctx.on_cleanup(
        _teardown(
            lambda: swf.terminate_workflow_execution(
                domain=domain, workflowId=workflow_id, runId=run_id
            ),
            "UnknownResourceFault",
        )
    )
    _shaped(run_id, "the started runId", 64)
    execution = {"workflowId": workflow_id, "runId": run_id}

    opening = swf.poll_for_decision_task(domain=domain, taskList=decider_list)
    _shaped(opening.get("taskToken"), "the opening decision task token", 1024)
    swf.respond_decision_task_completed(
        taskToken=opening["taskToken"], decisions=[_schedule(act_type, worker_list, "attempt-1")]
    )

    attempt = swf.poll_for_activity_task(domain=domain, taskList=worker_list, identity="worker-a")
    _shaped(attempt.get("taskToken"), "the first activity task token", 1024)
    assert (attempt["activityId"], attempt.get("input")) == (_ACTIVITY_ID, "attempt-1"), (
        f"the worker got activity {attempt['activityId']!r} with input {attempt.get('input')!r}"
    )
    reason = "card-declined"
    details = json.dumps({"code": 51, "retryable": True, "note": "insufficient funds"})
    swf.respond_activity_task_failed(taskToken=attempt["taskToken"], reason=reason, details=details)

    informed = swf.poll_for_decision_task(domain=domain, taskList=decider_list)
    _shaped(informed.get("taskToken"), "the token of the decision task after the failure", 1024)
    assert informed["workflowExecution"] == execution, (
        f"the decision task belongs to {informed['workflowExecution']!r}, expected {execution!r}"
    )
    assert informed["previousStartedEventId"] == opening["startedEventId"], (
        f"previousStartedEventId was {informed['previousStartedEventId']!r}, expected the opening "
        f"decision's {opening['startedEventId']!r}"
    )
    events = _full_events(swf, domain, decider_list, informed)
    by_id = {e["eventId"]: e for e in events}
    failed = [e for e in events if e["eventType"] == "ActivityTaskFailed"]
    assert len(failed) == 1, f"the decider saw {len(failed)} ActivityTaskFailed events, expected 1"
    attrs = failed[0]["activityTaskFailedEventAttributes"]
    assert (attrs.get("reason"), attrs.get("details")) == (reason, details), (
        f"ActivityTaskFailed carried reason/details {attrs.get('reason')!r}/{attrs.get('details')!r}"
    )
    scheduled = by_id.get(attrs["scheduledEventId"], {})
    assert scheduled.get("eventType") == "ActivityTaskScheduled" and scheduled[
        "activityTaskScheduledEventAttributes"
    ]["activityId"] == _ACTIVITY_ID, (
        f"scheduledEventId {attrs['scheduledEventId']} names {scheduled.get('eventType')!r}, "
        f"not the scheduling of {_ACTIVITY_ID!r}"
    )
    started = by_id.get(attrs["startedEventId"], {})
    assert started.get("eventType") == "ActivityTaskStarted" and started[
        "activityTaskStartedEventAttributes"
    ].get("identity") == "worker-a", (
        f"startedEventId {attrs['startedEventId']} names {started.get('eventType')!r}, "
        "not the start by worker-a"
    )
    follow = [
        e["eventType"] for e in events if e["eventId"] > failed[0]["eventId"]
    ]
    assert follow[:1] == ["DecisionTaskScheduled"] and follow[-1:] == ["DecisionTaskStarted"], (
        f"events after the failure were {follow!r}, expected a decision scheduled then started"
    )
    assert informed["startedEventId"] == events[-1]["eventId"], (
        f"startedEventId {informed['startedEventId']} is not the last event {events[-1]['eventId']}"
    )
    status = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"][
        "executionStatus"
    ]
    assert status == "OPEN", f"the failed activity left the execution {status!r}, expected OPEN"

    # The decider retries the activity under the same id, which is free again once closed.
    swf.respond_decision_task_completed(
        taskToken=informed["taskToken"], decisions=[_schedule(act_type, worker_list, "attempt-2")]
    )
    retry = swf.poll_for_activity_task(domain=domain, taskList=worker_list, identity="worker-b")
    _shaped(retry.get("taskToken"), "the retried activity task token", 1024)
    assert retry.get("input") == "attempt-2", f"the retry carried input {retry.get('input')!r}"
    swf.respond_activity_task_completed(taskToken=retry["taskToken"], result="charged")

    final = swf.poll_for_decision_task(domain=domain, taskList=decider_list)
    _shaped(final.get("taskToken"), "the token of the decision task after the completion", 1024)
    final_events = _full_events(swf, domain, decider_list, final)
    results = [
        e["activityTaskCompletedEventAttributes"]["result"]
        for e in final_events
        if e["eventType"] == "ActivityTaskCompleted"
    ]
    assert results == ["charged"], f"ActivityTaskCompleted results were {results!r}"
    swf.respond_decision_task_completed(
        taskToken=final["taskToken"],
        decisions=[
            {
                "decisionType": "CompleteWorkflowExecution",
                "completeWorkflowExecutionDecisionAttributes": {"result": "charged"},
            }
        ],
    )
    info = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "COMPLETED"), (
        f"the execution is {info['executionStatus']!r}/{info.get('closeStatus')!r}, "
        "expected CLOSED/COMPLETED"
    )
    kinds = [
        e["eventType"]
        for e in swf.get_workflow_execution_history(
            domain=domain, execution=execution, maximumPageSize=1000
        )["events"]
    ]
    assert (kinds.count("ActivityTaskFailed"), kinds.count("ActivityTaskCompleted")) == (1, 1), (
        f"the closed history holds {kinds.count('ActivityTaskFailed')} failures and "
        f"{kinds.count('ActivityTaskCompleted')} completions, expected one of each"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
