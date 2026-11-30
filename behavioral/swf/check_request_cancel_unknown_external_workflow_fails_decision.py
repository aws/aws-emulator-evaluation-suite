"""request-cancel-unknown-external-workflow-fails-decision."""
from __future__ import annotations

import re
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-cancel-unknown-external-workflow-fails-decision"
GROUP = "decisions"
SERVICES = ["swf"]

# SWF offers no DeleteDomain, so every run shares one domain instead of leaving one behind.
_DOMAIN = "sim2real-swf-shared"
# A run id is an opaque base64 string of at most 64 characters.
_RUN_ID = re.compile(r"[0-9A-Za-z+/=]{1,64}")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A RequestCancelExternalWorkflowExecution decision naming a workflow id with no open run records
    RequestCancelExternalWorkflowExecutionFailed(UNKNOWN_EXTERNAL_WORKFLOW_EXECUTION); naming a live run
    delivers the request to that run instead.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_RequestCancelExternalWorkflowExecutionFailedEventAttributes.html
    """
    swf = ctx.client("swf")
    domain = _ensure_domain(swf)
    caller_list = ctx.unique_name("sim2real-swf-dl-")
    target_list = ctx.unique_name("sim2real-swf-dl-")
    wf_type = {"name": ctx.unique_name("sim2real-swf-wt-"), "version": "v1"}
    swf.register_workflow_type(
        domain=domain, name=wf_type["name"], version=wf_type["version"],
        defaultTaskList={"name": caller_list}, defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="900", defaultChildPolicy="ABANDON",
    )
    ctx.on_cleanup(lambda: _retire_workflow_type(swf, domain, wf_type))

    caller = _start(ctx, swf, domain, wf_type, caller_list)
    target = _start(ctx, swf, domain, wf_type, target_list)
    absent_id = ctx.unique_name("sim2real-swf-never-")

    first = _take_decision(swf, domain, caller_list)
    swf.respond_decision_task_completed(taskToken=first["taskToken"], decisions=[{
        "decisionType": "RequestCancelExternalWorkflowExecution",
        "requestCancelExternalWorkflowExecutionDecisionAttributes": {
            "workflowId": absent_id, "control": "ghost-hop",
        },
    }])

    events = _events_until(swf, domain, caller, "RequestCancelExternalWorkflowExecutionFailed")
    by_type = _index(events)
    initiated = by_type.get("RequestCancelExternalWorkflowExecutionInitiated", [])
    assert len(initiated) == 1, f"expected one cancel-request initiation, saw {len(initiated)}"
    completed = by_type["DecisionTaskCompleted"]
    failed = by_type["RequestCancelExternalWorkflowExecutionFailed"]
    assert len(failed) == 1, f"expected one RequestCancelExternalWorkflowExecutionFailed, saw {len(failed)}"
    attrs = failed[0]["requestCancelExternalWorkflowExecutionFailedEventAttributes"]
    assert attrs["cause"] == "UNKNOWN_EXTERNAL_WORKFLOW_EXECUTION", (
        f"failure cause was {attrs['cause']!r}, expected 'UNKNOWN_EXTERNAL_WORKFLOW_EXECUTION'"
    )
    assert attrs["workflowId"] == absent_id, "the failure names a different workflow id than the decision"
    assert attrs.get("control") == "ghost-hop", f"failure control was {attrs.get('control')!r}"
    assert attrs["initiatedEventId"] == initiated[0]["eventId"], (
        f"failure points at initiation {attrs['initiatedEventId']!r}, "
        f"the initiation is event {initiated[0]['eventId']!r}"
    )
    assert attrs["decisionTaskCompletedEventId"] == completed[0]["eventId"], (
        f"failure points at event {attrs['decisionTaskCompletedEventId']!r}, the decision completed "
        f"as event {completed[0]['eventId']!r}"
    )
    assert "ExternalWorkflowExecutionCancelRequested" not in by_type, (
        "an unknown workflow id was reported as having received the cancel request"
    )
    desc = swf.describe_workflow_execution(domain=domain, execution=caller)
    assert desc["executionInfo"]["executionStatus"] == "OPEN", (
        f"the requesting run is {desc['executionInfo']['executionStatus']!r} after the failure, expected OPEN"
    )

    # Control: the same decision naming a live run reaches it.
    second = _take_decision(swf, domain, caller_list)
    seen = [e["eventType"] for e in second["events"]
            if e["eventType"] == "RequestCancelExternalWorkflowExecutionFailed"]
    assert seen == ["RequestCancelExternalWorkflowExecutionFailed"], (
        f"the next decision task did not show the failure; matching events {seen!r}"
    )
    swf.respond_decision_task_completed(taskToken=second["taskToken"], decisions=[{
        "decisionType": "RequestCancelExternalWorkflowExecution",
        "requestCancelExternalWorkflowExecutionDecisionAttributes": {
            "workflowId": target["workflowId"], "runId": target["runId"], "control": "real-hop",
        },
    }])
    after = _index(_events_until(swf, domain, caller, "ExternalWorkflowExecutionCancelRequested"))
    second_init = after["RequestCancelExternalWorkflowExecutionInitiated"]
    assert len(second_init) == 2, f"expected two initiations in all, saw {len(second_init)}"
    delivered = after["ExternalWorkflowExecutionCancelRequested"][0][
        "externalWorkflowExecutionCancelRequestedEventAttributes"]
    assert delivered["workflowExecution"] == target, "the delivered request names a different run"
    assert delivered["initiatedEventId"] == second_init[1]["eventId"], (
        f"delivery points at initiation {delivered['initiatedEventId']!r}, "
        f"expected {second_init[1]['eventId']!r}"
    )
    assert len(after["RequestCancelExternalWorkflowExecutionFailed"]) == 1, (
        "the request to a live run also failed"
    )

    landed = _index(_events_until(swf, domain, target, "WorkflowExecutionCancelRequested"))
    req = landed["WorkflowExecutionCancelRequested"][0]["workflowExecutionCancelRequestedEventAttributes"]
    assert req.get("externalWorkflowExecution") == caller, "the target's cancel request names another sender"
    assert req.get("externalInitiatedEventId") == second_init[1]["eventId"], (
        f"target records sender initiation {req.get('externalInitiatedEventId')!r}, "
        f"expected {second_init[1]['eventId']!r}"
    )
    info = swf.describe_workflow_execution(domain=domain, execution=target)["executionInfo"]
    assert info.get("cancelRequested") is True, (
        f"target cancelRequested was {info.get('cancelRequested')!r}, expected True"
    )


def _start(ctx, swf, domain: str, wf_type: dict, task_list: str) -> dict[str, str]:
    """Start one run of ``wf_type`` deciding on ``task_list``; cleanup terminates it."""
    wf_id = ctx.unique_name("sim2real-swf-run-")
    run_id = swf.start_workflow_execution(domain=domain, workflowId=wf_id, workflowType=wf_type,
                                          taskList={"name": task_list}, tagList=["sim2real"])["runId"]
    ctx.on_cleanup(_gone_ok(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=wf_id, runId=run_id),
        "UnknownResourceFault",
    ))
    assert isinstance(run_id, str) and _RUN_ID.fullmatch(run_id), (
        f"StartWorkflowExecution answered a runId of type {type(run_id).__name__} "
        f"and length {len(str(run_id))}, expected 1-64 base64 characters"
    )
    return {"workflowId": wf_id, "runId": run_id}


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


def _retire_workflow_type(swf, domain: str, wf_type: dict) -> None:
    """Deprecate then delete the check's workflow type."""
    _gone_ok(lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type),
             "UnknownResourceFault", "TypeDeprecatedFault")()
    _gone_ok(lambda: swf.delete_workflow_type(domain=domain, workflowType=wf_type),
             "UnknownResourceFault")()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
