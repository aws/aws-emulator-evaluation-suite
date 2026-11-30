"""unhandled-decision-blocks-complete-on-cancel-and-schedule-failures."""
from __future__ import annotations

import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unhandled-decision-blocks-complete-on-cancel-and-schedule-failures"
GROUP = "decisions"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"


_INCOMPATIBLE_SCHEDULE_DECISION = (
    "ValidationException",
    "Specified decision is incompatible with close decision: ScheduleActivityTask",
)


# timing:real-time — workflow: 10 s https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-timeout-types.html
@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """RequestCancelActivityTask(unknown activityId) batched with CompleteWorkflowExecution
    records that failure then CompleteWorkflowExecutionFailed(UNHANDLED_DECISION); batching
    ScheduleActivityTask(unregistered type) the same way is refused synchronously instead.
    """
    swf = ctx.client("swf")
    domain = _ensure_domain(swf, _DOMAIN)
    task_list = ctx.unique_name("sim2real-behav-swf-decisions-tl-")
    wf_name = ctx.unique_name("sim2real-behav-swf-decisions-wft-")
    wf_type = {"name": wf_name, "version": "1.0"}
    swf.register_workflow_type(
        domain=domain, name=wf_name, version="1.0",
        defaultTaskStartToCloseTimeout="10", defaultExecutionStartToCloseTimeout="300",
        defaultTaskList={"name": task_list}, defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _retire_workflow_type(swf, domain, wf_type))

    workflow_id_1 = ctx.unique_name("sim2real-behav-swf-decisions-wf1-")
    run_id_1 = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id_1, workflowType=wf_type, taskList={"name": task_list},
    )["runId"]
    execution_1 = {"workflowId": workflow_id_1, "runId": run_id_1}
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(
            domain=domain, workflowId=workflow_id_1, runId=run_id_1, reason="sim2real cleanup"),
        "UnknownResourceFault"))

    missing_activity_id = ctx.unique_name("sim2real-behav-swf-missing-activity-")
    bad_cancel = {
        "decisionType": "RequestCancelActivityTask",
        "requestCancelActivityTaskDecisionAttributes": {"activityId": missing_activity_id},
    }
    _assert_cancel_unknown_blocks_close(
        swf, domain, task_list, execution_1, bad_cancel, missing_activity_id,
        result_text="closed-after-cancel-refused",
    )

    workflow_id_2 = ctx.unique_name("sim2real-behav-swf-decisions-wf2-")
    run_id_2 = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id_2, workflowType=wf_type, taskList={"name": task_list},
    )["runId"]
    execution_2 = {"workflowId": workflow_id_2, "runId": run_id_2}
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(
            domain=domain, workflowId=workflow_id_2, runId=run_id_2, reason="sim2real cleanup"),
        "UnknownResourceFault"))

    missing_activity_type = {
        "name": ctx.unique_name("sim2real-behav-swf-missing-activity-type-"), "version": "1.0",
    }
    schedule_activity_id = ctx.unique_name("sim2real-behav-swf-schedule-")
    bad_schedule = {
        "decisionType": "ScheduleActivityTask",
        "scheduleActivityTaskDecisionAttributes": {
            "activityId": schedule_activity_id, "activityType": missing_activity_type,
        },
    }
    _assert_schedule_unregistered_conflicts_with_close(
        swf, domain, task_list, execution_2, bad_schedule, schedule_activity_id,
        missing_activity_type, result_text="closed-after-schedule-refused",
    )


def _assert_cancel_unknown_blocks_close(
    swf, domain: str, task_list: str, execution: dict, bad_cancel: dict,
    expected_activity_id: str, *, result_text: str,
) -> None:
    """Sends RequestCancelActivityTask(unknown activityId) batched with CompleteWorkflowExecution
    in one decision task; asserts RequestCancelActivityTaskFailed(ACTIVITY_ID_UNKNOWN) and
    CompleteWorkflowExecutionFailed(UNHANDLED_DECISION) both name the batch's own
    DecisionTaskCompleted, that no cancellation was requested, and that the execution is left
    open with a fresh decision task; then closes it with the same close decision sent alone.
    """
    first = _poll_decision_task(swf, domain, task_list)
    swf.respond_decision_task_completed(taskToken=first["taskToken"], decisions=[
        bad_cancel,
        {"decisionType": "CompleteWorkflowExecution",
         "completeWorkflowExecutionDecisionAttributes": {"result": result_text}},
    ])

    info = _poll_open_decision_tasks(swf, domain, execution, 1)
    assert info["executionInfo"]["executionStatus"] == "OPEN", (
        f"executionStatus after the blocked close was {info['executionInfo']['executionStatus']!r}, "
        "expected the execution to stay open"
    )

    second = _poll_decision_task(swf, domain, task_list)
    new_events = [e for e in second["events"] if e["eventId"] > second["previousStartedEventId"]]
    new_types = [e["eventType"] for e in new_events]
    assert "RequestCancelActivityTaskFailed" in new_types, (
        f"RequestCancelActivityTaskFailed did not appear after the blocked cancel; "
        f"new events were {new_types!r}"
    )
    assert "ActivityTaskCancelRequested" not in new_types, (
        f"a cancellation was requested for an activity id that was never scheduled: {new_types!r}"
    )

    decision_completed = next(e for e in new_events if e["eventType"] == "DecisionTaskCompleted")
    failure = next(e for e in new_events if e["eventType"] == "RequestCancelActivityTaskFailed")
    failure_attrs = failure["requestCancelActivityTaskFailedEventAttributes"]
    assert failure_attrs["cause"] == "ACTIVITY_ID_UNKNOWN", (
        f"RequestCancelActivityTaskFailed.cause was {failure_attrs['cause']!r}"
    )
    assert failure_attrs["activityId"] == expected_activity_id, (
        f"RequestCancelActivityTaskFailed.activityId was {failure_attrs['activityId']!r}, "
        f"expected {expected_activity_id!r}"
    )
    assert failure_attrs["decisionTaskCompletedEventId"] == decision_completed["eventId"], (
        f"RequestCancelActivityTaskFailed named decisionTaskCompletedEventId "
        f"{failure_attrs['decisionTaskCompletedEventId']!r}, not the batch's own "
        f"{decision_completed['eventId']!r}"
    )

    close_failed = next(e for e in new_events if e["eventType"] == "CompleteWorkflowExecutionFailed")
    close_attrs = close_failed["completeWorkflowExecutionFailedEventAttributes"]
    assert close_attrs["cause"] == "UNHANDLED_DECISION", (
        f"CompleteWorkflowExecutionFailed.cause was {close_attrs['cause']!r}, expected 'UNHANDLED_DECISION'"
    )
    assert close_attrs["decisionTaskCompletedEventId"] == decision_completed["eventId"], (
        f"CompleteWorkflowExecutionFailed named decisionTaskCompletedEventId "
        f"{close_attrs['decisionTaskCompletedEventId']!r}, not the batch's own "
        f"{decision_completed['eventId']!r}"
    )
    assert failure["eventId"] < close_failed["eventId"], (
        f"RequestCancelActivityTaskFailed (eventId {failure['eventId']!r}) did not precede "
        f"CompleteWorkflowExecutionFailed (eventId {close_failed['eventId']!r})"
    )

    # Positive control: the same close, sent alone on the fresh decision task, actually closes it.
    swf.respond_decision_task_completed(taskToken=second["taskToken"], decisions=[
        {"decisionType": "CompleteWorkflowExecution",
         "completeWorkflowExecutionDecisionAttributes": {"result": result_text}},
    ])
    _assert_closed_with_result(swf, domain, execution, result_text)


def _assert_schedule_unregistered_conflicts_with_close(
    swf, domain: str, task_list: str, execution: dict, bad_schedule: dict,
    expected_activity_id: str, expected_activity_type: dict, *, result_text: str,
) -> None:
    """Batching ScheduleActivityTask(unregistered type) with CompleteWorkflowExecution is
    refused whole, synchronously, as an incompatible decision pairing; the refused call spends
    the decision task's token without completing it, so SWF times that task out and reschedules
    a fresh one. Sent alone on the fresh task, the same ScheduleActivityTask is accepted and
    records ScheduleActivityTaskFailed(ACTIVITY_TYPE_DOES_NOT_EXIST); the execution then closes
    cleanly.
    """
    first = _poll_decision_task(swf, domain, task_list)
    _expect_error(
        lambda: swf.respond_decision_task_completed(
            taskToken=first["taskToken"],
            decisions=[bad_schedule, {"decisionType": "CompleteWorkflowExecution",
                                       "completeWorkflowExecutionDecisionAttributes":
                                           {"result": result_text}}],
        ),
        *_INCOMPATIBLE_SCHEDULE_DECISION,
    )

    info = swf.describe_workflow_execution(domain=domain, execution=execution)
    assert info["executionInfo"]["executionStatus"] == "OPEN", (
        f"executionStatus after the refused pairing was {info['executionInfo']['executionStatus']!r}"
    )

    # The refused call never completed the decision task; SWF leaves it to time out on its own
    # and reschedules a fresh one, which a decider polls for like any other.
    rescheduled = _poll_decision_task(swf, domain, task_list, timeout_s=180.0)
    pre_reschedule = [e["eventType"] for e in rescheduled["events"]
                      if e["eventId"] > rescheduled["previousStartedEventId"]]
    assert "DecisionTaskTimedOut" in pre_reschedule, (
        f"the refused decision task was not timed out and rescheduled: {pre_reschedule!r}"
    )
    timed_out = next(e for e in rescheduled["events"] if e["eventType"] == "DecisionTaskTimedOut")
    timeout_type = timed_out["decisionTaskTimedOutEventAttributes"]["timeoutType"]
    assert timeout_type == "START_TO_CLOSE", f"DecisionTaskTimedOut.timeoutType was {timeout_type!r}"

    swf.respond_decision_task_completed(taskToken=rescheduled["taskToken"], decisions=[bad_schedule])

    second = _poll_decision_task(swf, domain, task_list)
    new_events = [e for e in second["events"] if e["eventId"] > second["previousStartedEventId"]]
    new_types = [e["eventType"] for e in new_events]
    assert "ScheduleActivityTaskFailed" in new_types, (
        f"ScheduleActivityTaskFailed did not appear after the retried schedule; "
        f"new events were {new_types!r}"
    )
    assert "ActivityTaskScheduled" not in new_types, (
        f"an activity was scheduled for a type that was never registered: {new_types!r}"
    )
    failed = next(e for e in new_events if e["eventType"] == "ScheduleActivityTaskFailed")
    attrs = failed["scheduleActivityTaskFailedEventAttributes"]
    assert attrs["cause"] == "ACTIVITY_TYPE_DOES_NOT_EXIST", (
        f"ScheduleActivityTaskFailed.cause was {attrs['cause']!r}"
    )
    assert attrs["activityId"] == expected_activity_id, (
        f"ScheduleActivityTaskFailed.activityId was {attrs['activityId']!r}, "
        f"expected {expected_activity_id!r}"
    )
    assert attrs["activityType"] == expected_activity_type, (
        f"ScheduleActivityTaskFailed.activityType was {attrs['activityType']!r}, "
        f"expected {expected_activity_type!r}"
    )

    # Positive control: close cleanly now that the schedule decision has been resolved.
    swf.respond_decision_task_completed(taskToken=second["taskToken"], decisions=[
        {"decisionType": "CompleteWorkflowExecution",
         "completeWorkflowExecutionDecisionAttributes": {"result": result_text}},
    ])
    _assert_closed_with_result(swf, domain, execution, result_text)


def _assert_closed_with_result(swf, domain: str, execution: dict, result_text: str) -> None:
    """Asserts the execution's history carries one WorkflowExecutionCompleted with ``result_text``
    and DescribeWorkflowExecution now reports it CLOSED/COMPLETED."""
    closed_events = _execution_history(swf, domain, execution)
    completed = [e for e in closed_events if e["eventType"] == "WorkflowExecutionCompleted"]
    assert len(completed) == 1, f"expected one WorkflowExecutionCompleted, got {completed!r}"
    assert completed[0]["workflowExecutionCompletedEventAttributes"]["result"] == result_text, (
        "WorkflowExecutionCompleted.result was "
        f"{completed[0]['workflowExecutionCompletedEventAttributes']['result']!r}"
    )
    info = swf.describe_workflow_execution(domain=domain, execution=execution)
    assert (info["executionInfo"]["executionStatus"], info["executionInfo"].get("closeStatus")) == (
        "CLOSED", "COMPLETED"
    ), (
        f"execution after the clean close was {info['executionInfo']['executionStatus']!r}/"
        f"{info['executionInfo'].get('closeStatus')!r}"
    )


def _expect_error(fn, code: str, message: str) -> None:
    """Asserts ``fn`` raises exactly ``(code, message)``; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {(code, message)!r} but the call succeeded: {result!r}")


def _poll_open_decision_tasks(
    swf, domain: str, execution: dict, expected: int, timeout_s: float = 30.0,
) -> dict[str, Any]:
    """DescribeWorkflowExecution polled until openCounts.openDecisionTasks reaches ``expected``:
    the summary can briefly lag the history event that just posted."""
    deadline = time.monotonic() + timeout_s
    info = swf.describe_workflow_execution(domain=domain, execution=execution)
    while info["openCounts"]["openDecisionTasks"] != expected:
        assert time.monotonic() < deadline, (
            f"openDecisionTasks stayed at {info['openCounts']['openDecisionTasks']!r}, "
            f"never reached {expected!r} within {timeout_s:.0f}s"
        )
        time.sleep(1.0)
        info = swf.describe_workflow_execution(domain=domain, execution=execution)
    return info


def _poll_decision_task(swf, domain: str, task_list: str, timeout_s: float = 90.0) -> dict[str, Any]:
    """The next decision task on ``task_list``, with every history page merged into ``events``."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        task = swf.poll_for_decision_task(domain=domain, taskList={"name": task_list})
        if not task.get("taskToken"):
            continue
        events = list(task["events"])
        next_token = task.get("nextPageToken")
        while next_token:
            page = swf.poll_for_decision_task(
                domain=domain, taskList={"name": task_list}, nextPageToken=next_token)
            events.extend(page["events"])
            next_token = page.get("nextPageToken")
        task["events"] = events
        return task
    raise AssertionError(f"no decision task arrived on {task_list!r} within {timeout_s:.0f}s")


def _execution_history(swf, domain: str, execution: dict) -> list[dict[str, Any]]:
    """The full, paginated event history of ``execution``, oldest first."""
    events: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"domain": domain, "execution": execution}
        if token:
            kwargs["nextPageToken"] = token
        page = swf.get_workflow_execution_history(**kwargs)
        events.extend(page["events"])
        token = page.get("nextPageToken")
        if not token:
            return events


def _ensure_domain(swf, name: str) -> str:
    """The account's shared SWF domain, registered if absent and never deprecated: SWF has no
    DeleteDomain, and a deprecated domain counts toward the registered-domain quota."""
    try:
        status = swf.describe_domain(name=name)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=name, workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real:infra", "value": "swf-shared"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=name)
    except ClientError as exc:
        # A concurrent run registered or restored it first.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return name


def _retire_workflow_type(swf, domain: str, wf_type: dict) -> None:
    """Deprecates then deletes a workflow type this check registered; the shared domain would
    otherwise keep it forever since SWF never deletes a domain's types on its own."""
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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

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
