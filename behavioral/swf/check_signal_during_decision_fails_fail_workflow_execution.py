"""signal-during-decision-fails-fail-workflow-execution."""
from __future__ import annotations

import re
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "signal-during-decision-fails-fail-workflow-execution"
GROUP = "decisions"
SERVICES = ["swf"]

# SWF offers no DeleteDomain, so every run shares one domain instead of leaving one behind.
_DOMAIN = "sim2real-swf-shared"
# A run id is an opaque base64 string of at most 64 characters.
_RUN_ID = re.compile(r"[0-9A-Za-z+/=]{1,64}")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A signal recorded while a decision task is in flight makes that task's FailWorkflowExecution
    fail with UNHANDLED_DECISION; the run stays open and the next decision, seeing the signal, fails it.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_Decision.html
    """
    swf = ctx.client("swf")
    domain = _ensure_domain(swf)
    decider_list = ctx.unique_name("sim2real-swf-dl-")
    wf_type = {"name": ctx.unique_name("sim2real-swf-wt-"), "version": "v1"}
    swf.register_workflow_type(
        domain=domain, name=wf_type["name"], version=wf_type["version"],
        defaultTaskList={"name": decider_list}, defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="900", defaultChildPolicy="ABANDON",
    )
    ctx.on_cleanup(lambda: _retire_workflow_type(swf, domain, wf_type))

    wf_id = ctx.unique_name("sim2real-swf-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=wf_id, workflowType=wf_type, input="order-17",
        tagList=["sim2real"],
    )["runId"]
    execution = {"workflowId": wf_id, "runId": run_id}
    ctx.on_cleanup(_gone_ok(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=wf_id, runId=run_id),
        "UnknownResourceFault",
    ))
    assert isinstance(run_id, str) and _RUN_ID.fullmatch(run_id), (
        f"StartWorkflowExecution answered a runId of type {type(run_id).__name__} "
        f"and length {len(str(run_id))}, expected 1-64 base64 characters"
    )

    first = _take_decision(swf, domain, decider_list)
    assert isinstance(first["taskToken"], str) and first["taskToken"], (
        f"the decision task carried a taskToken of type {type(first['taskToken']).__name__}, "
        "expected a non-empty string"
    )
    # Arrives after the decider took the task and before it answers.
    swf.signal_workflow_execution(domain=domain, workflowId=wf_id, runId=run_id,
                                  signalName="price-changed", input="42.50")
    swf.respond_decision_task_completed(taskToken=first["taskToken"], decisions=[{
        "decisionType": "FailWorkflowExecution",
        "failWorkflowExecutionDecisionAttributes": {"reason": "stock-out", "details": "sku-9"},
    }])

    events = _events_until(swf, domain, execution, "FailWorkflowExecutionFailed")
    by_type = _index(events)
    signaled = by_type.get("WorkflowExecutionSignaled", [])
    assert len(signaled) == 1, f"expected one WorkflowExecutionSignaled, saw {len(signaled)}"
    completed = by_type.get("DecisionTaskCompleted", [])
    assert len(completed) == 1, f"expected one DecisionTaskCompleted, saw {len(completed)}"
    refused = by_type["FailWorkflowExecutionFailed"]
    assert len(refused) == 1, f"expected one FailWorkflowExecutionFailed, saw {len(refused)}"
    attrs = refused[0]["failWorkflowExecutionFailedEventAttributes"]
    assert attrs["cause"] == "UNHANDLED_DECISION", (
        f"FailWorkflowExecutionFailed cause was {attrs['cause']!r}, expected 'UNHANDLED_DECISION'"
    )
    assert attrs["decisionTaskCompletedEventId"] == completed[0]["eventId"], (
        f"failure points at event {attrs['decisionTaskCompletedEventId']!r}, the completed "
        f"decision task is event {completed[0]['eventId']!r}"
    )
    assert signaled[0]["eventId"] < completed[0]["eventId"], (
        f"signal event {signaled[0]['eventId']!r} should precede the decision completion "
        f"{completed[0]['eventId']!r}"
    )
    assert "WorkflowExecutionFailed" not in by_type, (
        "the run was failed although its closing decision was refused"
    )
    desc = swf.describe_workflow_execution(domain=domain, execution=execution)
    assert desc["executionInfo"]["executionStatus"] == "OPEN", (
        f"status after the refused close was {desc['executionInfo']['executionStatus']!r}, expected OPEN"
    )
    assert desc["openCounts"]["openDecisionTasks"] == 1, (
        f"open decision tasks after the refused close: {desc['openCounts']['openDecisionTasks']!r}, "
        "expected 1"
    )

    # The next decision task carries the signal; the same closing decision now succeeds.
    second = _take_decision(swf, domain, decider_list)
    seen = [e for e in second["events"] if e["eventType"] == "WorkflowExecutionSignaled"]
    assert [(s["workflowExecutionSignaledEventAttributes"]["signalName"],
             s["workflowExecutionSignaledEventAttributes"].get("input")) for s in seen] == [
        ("price-changed", "42.50")], f"signals visible to the second decision: {seen!r}"
    swf.respond_decision_task_completed(taskToken=second["taskToken"], decisions=[{
        "decisionType": "FailWorkflowExecution",
        "failWorkflowExecutionDecisionAttributes": {"reason": "stock-out", "details": "sku-9"},
    }])
    closed = _index(_events_until(swf, domain, execution, "WorkflowExecutionFailed"))
    final = closed["WorkflowExecutionFailed"][0]["workflowExecutionFailedEventAttributes"]
    assert (final.get("reason"), final.get("details")) == ("stock-out", "sku-9"), (
        f"WorkflowExecutionFailed carried {final!r}"
    )
    assert len(closed["FailWorkflowExecutionFailed"]) == 1, (
        f"the accepted close added a failure: {len(closed['FailWorkflowExecutionFailed'])} failures"
    )
    info = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "FAILED"), (
        f"after the accepted close the run was {info['executionStatus']!r}/{info.get('closeStatus')!r}"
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
