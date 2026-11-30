"""signal-external-workflow-unknown-target-fails-in-history."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "signal-external-workflow-unknown-target-fails-in-history"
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


def _open_ids(swf, workflow_id: str) -> list:
    ids, token = [], None
    while True:
        kw = {"nextPageToken": token} if token else {}
        page = swf.list_open_workflow_executions(
            domain=_DOMAIN, startTimeFilter={"oldestDate": 0},
            executionFilter={"workflowId": workflow_id}, **kw,
        )
        ids.extend(i["execution"]["workflowId"] for i in page["executionInfos"])
        token = page.get("nextPageToken")
        if not token:
            return ids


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
    """A SignalExternalWorkflowExecution decision naming a workflow id with no open execution is
    recorded as SignalExternalWorkflowExecutionFailed (UNKNOWN_EXTERNAL_WORKFLOW_EXECUTION), while
    the same decision naming an open execution delivers the signal to that execution's history.
    """
    swf = ctx.client("swf", config=Config(read_timeout=75))
    _ensure_domain(swf)

    wf_type = {"name": ctx.unique_name("sim2real-swf-sigtype-"), "version": _VERSION}
    swf.register_workflow_type(
        domain=_DOMAIN, name=wf_type["name"], version=_VERSION,
        defaultTaskStartToCloseTimeout="120", defaultExecutionStartToCloseTimeout="900",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _drop_workflow_type(swf, wf_type))

    sender_tl = ctx.unique_name("sim2real-swf-sender-tl-")
    receiver_tl = ctx.unique_name("sim2real-swf-receiver-tl-")
    sender_id = ctx.unique_name("sim2real-swf-sender-")
    receiver_id = ctx.unique_name("sim2real-swf-receiver-")
    ghost_id = ctx.unique_name("sim2real-swf-ghost-")

    receiver_run = swf.start_workflow_execution(
        domain=_DOMAIN, workflowId=receiver_id, workflowType=wf_type,
        taskList={"name": receiver_tl},
    )["runId"]
    ctx.on_cleanup(lambda: _terminate(swf, receiver_id, receiver_run))
    sender_run = swf.start_workflow_execution(
        domain=_DOMAIN, workflowId=sender_id, workflowType=wf_type,
        taskList={"name": sender_tl},
    )["runId"]
    ctx.on_cleanup(lambda: _terminate(swf, sender_id, sender_run))
    sender = {"workflowId": sender_id, "runId": sender_run}
    receiver = {"workflowId": receiver_id, "runId": receiver_run}

    task = _decision_task(swf, sender_tl, min(120.0, ctx.time_left() / 3))
    swf.respond_decision_task_completed(taskToken=task["taskToken"], decisions=[
        {"decisionType": "SignalExternalWorkflowExecution",
         "signalExternalWorkflowExecutionDecisionAttributes": {
             "workflowId": receiver_id, "signalName": "deliver", "input": "payload-one",
             "control": "to-open-run"}},
        {"decisionType": "SignalExternalWorkflowExecution",
         "signalExternalWorkflowExecutionDecisionAttributes": {
             "workflowId": ghost_id, "signalName": "deliver", "input": "payload-two",
             "control": "to-missing-run"}},
    ])

    def settled(events: list) -> bool:
        kinds = [e["eventType"] for e in events]
        return ("ExternalWorkflowExecutionSignaled" in kinds
                and "SignalExternalWorkflowExecutionFailed" in kinds)

    events = _history_until(swf, sender, settled, min(120.0, ctx.time_left() / 3))
    completed = [e["eventId"] for e in events if e["eventType"] == "DecisionTaskCompleted"]
    assert len(completed) == 1, f"expected one DecisionTaskCompleted, saw eventIds {completed!r}"

    initiated = {
        e["signalExternalWorkflowExecutionInitiatedEventAttributes"]["workflowId"]: e
        for e in events if e["eventType"] == "SignalExternalWorkflowExecutionInitiated"
    }
    assert sorted(initiated) == sorted([receiver_id, ghost_id]), (
        f"initiated events named {len(initiated)} distinct workflow id(s); expected the receiver "
        "and the missing id"
    )
    for event in initiated.values():
        attrs = event["signalExternalWorkflowExecutionInitiatedEventAttributes"]
        assert attrs["decisionTaskCompletedEventId"] == completed[0], (
            f"an initiated event pointed at decision event {attrs['decisionTaskCompletedEventId']!r}, "
            f"not {completed[0]!r}"
        )

    failed = [e for e in events if e["eventType"] == "SignalExternalWorkflowExecutionFailed"]
    assert len(failed) == 1, f"expected one SignalExternalWorkflowExecutionFailed, got {len(failed)}"
    fattrs = failed[0]["signalExternalWorkflowExecutionFailedEventAttributes"]
    assert fattrs["cause"] == "UNKNOWN_EXTERNAL_WORKFLOW_EXECUTION", (
        f"failure cause was {fattrs['cause']!r}"
    )
    assert fattrs["workflowId"] == ghost_id, "the failure did not name the missing workflow id"
    assert fattrs["control"] == "to-missing-run", f"failure control was {fattrs.get('control')!r}"
    assert fattrs["initiatedEventId"] == initiated[ghost_id]["eventId"], (
        f"failure linked initiatedEventId {fattrs['initiatedEventId']!r}, expected "
        f"{initiated[ghost_id]['eventId']!r}"
    )
    assert fattrs["decisionTaskCompletedEventId"] == completed[0], (
        f"failure linked decision event {fattrs['decisionTaskCompletedEventId']!r}, "
        f"expected {completed[0]!r}"
    )

    # Positive control: the signal to the open execution was delivered and linked back.
    signaled = [e for e in events if e["eventType"] == "ExternalWorkflowExecutionSignaled"]
    assert len(signaled) == 1, f"expected one ExternalWorkflowExecutionSignaled, got {len(signaled)}"
    sattrs = signaled[0]["externalWorkflowExecutionSignaledEventAttributes"]
    assert sattrs["initiatedEventId"] == initiated[receiver_id]["eventId"], (
        f"delivery linked initiatedEventId {sattrs['initiatedEventId']!r}, expected "
        f"{initiated[receiver_id]['eventId']!r}"
    )
    assert sattrs["workflowExecution"] == receiver, "delivery named another execution than the receiver"

    received = _history_until(
        swf, receiver,
        lambda evs: any(e["eventType"] == "WorkflowExecutionSignaled" for e in evs),
        min(60.0, ctx.time_left() / 3),
    )
    got = [e["workflowExecutionSignaledEventAttributes"] for e in received
           if e["eventType"] == "WorkflowExecutionSignaled"]
    assert len(got) == 1, f"receiver recorded {len(got)} signals, expected exactly one"
    assert (got[0]["signalName"], got[0]["input"]) == ("deliver", "payload-one"), (
        f"receiver's signal was {(got[0]['signalName'], got[0].get('input'))!r}"
    )
    assert got[0]["externalWorkflowExecution"] == sender, "the signal did not name the sender's run"
    assert got[0]["externalInitiatedEventId"] == initiated[receiver_id]["eventId"], (
        f"externalInitiatedEventId was {got[0]['externalInitiatedEventId']!r}"
    )

    # The failed signal reached nothing. The listing is eventually consistent, so it is first
    # polled until it indexes the open receiver; only then is the missing id's empty answer read.
    deadline = time.monotonic() + min(90.0, ctx.time_left() / 3)
    while _open_ids(swf, receiver_id) != [receiver_id]:
        if time.monotonic() > deadline:
            raise AssertionError("the open receiver never appeared in the open-execution listing")
        time.sleep(1)
    open_ghost = _open_ids(swf, ghost_id)
    assert open_ghost == [], f"{len(open_ghost)} execution(s) listed under the missing workflow id"

    # The sender stays open, with a fresh decision task scheduled for the outcomes.
    info = swf.describe_workflow_execution(domain=_DOMAIN, execution=sender)
    assert info["executionInfo"]["executionStatus"] == "OPEN", (
        f"sender status was {info['executionInfo']['executionStatus']!r}"
    )
    assert info["openCounts"]["openDecisionTasks"] == 1, (
        f"sender had {info['openCounts']['openDecisionTasks']!r} open decision tasks, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
