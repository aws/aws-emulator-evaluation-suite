"""activity-result-during-decision-fails-cancel-workflow-execution."""
from __future__ import annotations

import re
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-result-during-decision-fails-cancel-workflow-execution"
GROUP = "decisions"
SERVICES = ["swf"]

# SWF offers no DeleteDomain, so every run shares one domain instead of leaving one behind.
_DOMAIN = "sim2real-swf-shared"
# A run id is an opaque base64 string of at most 64 characters.
_RUN_ID = re.compile(r"[0-9A-Za-z+/=]{1,64}")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An activity result recorded while a decision task is in flight makes its CancelWorkflowExecution
    fail with UNHANDLED_DECISION; the run stays open and the next decision, seeing the result, cancels it.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_Decision.html
    """
    swf = ctx.client("swf")
    domain = _ensure_domain(swf)
    decider_list = ctx.unique_name("sim2real-swf-dl-")
    worker_list = ctx.unique_name("sim2real-swf-al-")
    act_type = {"name": ctx.unique_name("sim2real-swf-at-"), "version": "v1"}
    swf.register_activity_type(
        domain=domain, name=act_type["name"], version=act_type["version"],
        defaultTaskList={"name": worker_list}, defaultTaskStartToCloseTimeout="300",
        defaultTaskScheduleToStartTimeout="300", defaultTaskScheduleToCloseTimeout="600",
        defaultTaskHeartbeatTimeout="NONE",
    )
    ctx.on_cleanup(lambda: _retire_type(swf, domain, "activity", act_type))
    wf_type = {"name": ctx.unique_name("sim2real-swf-wt-"), "version": "v1"}
    swf.register_workflow_type(
        domain=domain, name=wf_type["name"], version=wf_type["version"],
        defaultTaskList={"name": decider_list}, defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="900", defaultChildPolicy="ABANDON",
    )
    ctx.on_cleanup(lambda: _retire_type(swf, domain, "workflow", wf_type))

    wf_id = ctx.unique_name("sim2real-swf-run-")
    run_id = swf.start_workflow_execution(domain=domain, workflowId=wf_id, workflowType=wf_type,
                                          tagList=["sim2real"])["runId"]
    execution = {"workflowId": wf_id, "runId": run_id}
    ctx.on_cleanup(_gone_ok(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=wf_id, runId=run_id),
        "UnknownResourceFault",
    ))
    assert isinstance(run_id, str) and _RUN_ID.fullmatch(run_id), (
        f"StartWorkflowExecution answered a runId of type {type(run_id).__name__} "
        f"and length {len(str(run_id))}, expected 1-64 base64 characters"
    )

    opening = _take_decision(swf, domain, decider_list)
    swf.respond_decision_task_completed(taskToken=opening["taskToken"], decisions=[{
        "decisionType": "ScheduleActivityTask",
        "scheduleActivityTaskDecisionAttributes": {
            "activityType": act_type, "activityId": "pack-box", "input": "box-3",
        },
    }])
    work = _take_activity(swf, domain, worker_list)
    assert (work["activityId"], work.get("input")) == ("pack-box", "box-3"), (
        f"worker received activity {work['activityId']!r} with input {work.get('input')!r}"
    )

    swf.request_cancel_workflow_execution(domain=domain, workflowId=wf_id, runId=run_id)
    cancel_turn = _take_decision(swf, domain, decider_list)
    kinds = [e["eventType"] for e in cancel_turn["events"]]
    assert "WorkflowExecutionCancelRequested" in kinds, (
        f"the decision after the cancel request did not carry it; events were {kinds!r}"
    )
    # The result lands while the decider holds the cancel-request decision task.
    swf.respond_activity_task_completed(taskToken=work["taskToken"], result="packed")
    swf.respond_decision_task_completed(taskToken=cancel_turn["taskToken"], decisions=[{
        "decisionType": "CancelWorkflowExecution",
        "cancelWorkflowExecutionDecisionAttributes": {"details": "customer-withdrew"},
    }])

    events = _events_until(swf, domain, execution, "CancelWorkflowExecutionFailed")
    by_type = _index(events)
    done = by_type.get("ActivityTaskCompleted", [])
    assert len(done) == 1, f"expected one ActivityTaskCompleted, saw {len(done)}"
    completions = by_type.get("DecisionTaskCompleted", [])
    assert len(completions) == 2, f"expected two DecisionTaskCompleted, saw {len(completions)}"
    refused = by_type["CancelWorkflowExecutionFailed"]
    assert len(refused) == 1, f"expected one CancelWorkflowExecutionFailed, saw {len(refused)}"
    attrs = refused[0]["cancelWorkflowExecutionFailedEventAttributes"]
    assert attrs["cause"] == "UNHANDLED_DECISION", (
        f"CancelWorkflowExecutionFailed cause was {attrs['cause']!r}, expected 'UNHANDLED_DECISION'"
    )
    assert attrs["decisionTaskCompletedEventId"] == completions[1]["eventId"], (
        f"failure points at event {attrs['decisionTaskCompletedEventId']!r}, the cancel decision "
        f"completed as event {completions[1]['eventId']!r}"
    )
    assert done[0]["eventId"] < completions[1]["eventId"], (
        f"activity result {done[0]['eventId']!r} should precede the decision completion "
        f"{completions[1]['eventId']!r}"
    )
    assert "WorkflowExecutionCanceled" not in by_type, (
        "the run was canceled although its closing decision was refused"
    )
    desc = swf.describe_workflow_execution(domain=domain, execution=execution)
    assert desc["executionInfo"]["executionStatus"] == "OPEN", (
        f"status after the refused cancel was {desc['executionInfo']['executionStatus']!r}, expected OPEN"
    )
    assert desc["executionInfo"].get("cancelRequested") is True, (
        f"cancelRequested after the refused cancel was {desc['executionInfo'].get('cancelRequested')!r}"
    )
    assert desc["openCounts"]["openDecisionTasks"] == 1, (
        f"open decision tasks after the refused cancel: {desc['openCounts']['openDecisionTasks']!r}, "
        "expected 1"
    )

    # The next decision task carries the result; the same cancel decision now closes the run.
    last_turn = _take_decision(swf, domain, decider_list)
    results = [e["activityTaskCompletedEventAttributes"].get("result")
               for e in last_turn["events"] if e["eventType"] == "ActivityTaskCompleted"]
    assert results == ["packed"], f"activity results visible to the last decision: {results!r}"
    swf.respond_decision_task_completed(taskToken=last_turn["taskToken"], decisions=[{
        "decisionType": "CancelWorkflowExecution",
        "cancelWorkflowExecutionDecisionAttributes": {"details": "customer-withdrew"},
    }])
    closed = _index(_events_until(swf, domain, execution, "WorkflowExecutionCanceled"))
    final = closed["WorkflowExecutionCanceled"][0]["workflowExecutionCanceledEventAttributes"]
    assert final.get("details") == "customer-withdrew", f"WorkflowExecutionCanceled carried {final!r}"
    assert len(closed["CancelWorkflowExecutionFailed"]) == 1, (
        f"the accepted cancel added a failure: {len(closed['CancelWorkflowExecutionFailed'])} failures"
    )
    info = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "CANCELED"), (
        f"after the accepted cancel the run was {info['executionStatus']!r}/{info.get('closeStatus')!r}"
    )


def _ensure_domain(swf) -> str:
    """Register the shared domain when it is absent, or restore it when deprecated."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = "ABSENT"
    try:
        if status == "ABSENT":
            swf.register_domain(name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1",
                                tags=[{"key": "sim2real", "value": "swf-shared"}])
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":  # another run got there first
            raise
    return _DOMAIN


def _take_decision(swf, domain: str, task_list: str) -> dict[str, Any]:
    """Poll ``task_list`` until a decision task arrives; its full history is in ``events``."""
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        task = swf.poll_for_decision_task(domain=domain, taskList={"name": task_list})
        if not task.get("taskToken"):
            continue
        events = list(task["events"])
        page = task.get("nextPageToken")
        while page:
            more = swf.poll_for_decision_task(domain=domain, taskList={"name": task_list},
                                              nextPageToken=page)
            events += more["events"]
            page = more.get("nextPageToken")
        task["events"] = events
        return task
    raise AssertionError(f"no decision task reached task list {task_list!r} within 150 s")


def _take_activity(swf, domain: str, task_list: str) -> dict[str, Any]:
    """Poll ``task_list`` until an activity task arrives."""
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        task = swf.poll_for_activity_task(domain=domain, taskList={"name": task_list})
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no activity task reached task list {task_list!r} within 150 s")


def _events_until(swf, domain: str, execution: dict, event_type: str) -> list[dict[str, Any]]:
    """The full history once it holds an ``event_type`` event."""
    deadline = time.monotonic() + 60
    while True:
        events: list[dict[str, Any]] = []
        kw: dict[str, Any] = {"domain": domain, "execution": execution}
        while True:
            page = swf.get_workflow_execution_history(**kw)
            events += page["events"]
            if not page.get("nextPageToken"):
                break
            kw["nextPageToken"] = page["nextPageToken"]
        if any(e["eventType"] == event_type for e in events):
            return events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {event_type} within 60 s; history was {[e['eventType'] for e in events]!r}"
            )
        time.sleep(1)


def _index(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for e in events:
        out.setdefault(e["eventType"], []).append(e)
    return out


def _gone_ok(undo, *gone: str):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _retire_type(swf, domain: str, kind: str, ref: dict) -> None:
    """Deprecate then delete one of the check's activity or workflow types."""
    key = f"{kind}Type"
    _gone_ok(lambda: getattr(swf, f"deprecate_{kind}_type")(domain=domain, **{key: ref}),
             "UnknownResourceFault", "TypeDeprecatedFault")()
    _gone_ok(lambda: getattr(swf, f"delete_{kind}_type")(domain=domain, **{key: ref}),
             "UnknownResourceFault")()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
