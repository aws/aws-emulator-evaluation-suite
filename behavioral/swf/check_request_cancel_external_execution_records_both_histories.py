"""request-cancel-external-execution-records-both-histories."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-cancel-external-execution-records-both-histories"
GROUP = "decisions"
SERVICES = ["swf"]

_DECIDER_CFG = Config(read_timeout=75, retries={"max_attempts": 2})


def _quiet_if(undo, *already_gone: str):
    """Run ``undo``; return on ``already_gone`` codes only and raise on any other failure."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in already_gone:
                raise

    return call


def _decision_token(swf, domain: str, task_list: str, budget_s: float = 150) -> str:
    deadline = time.monotonic() + budget_s
    for _ in range(6):
        token = swf.poll_for_decision_task(
            domain=domain, taskList={"name": task_list}, identity="cancel-decider"
        ).get("taskToken")
        if token:
            return token
        if time.monotonic() > deadline:
            break
    raise AssertionError(f"no decision task came on {task_list!r}")


def _await_event(swf, domain: str, execution: dict, event_type: str, budget_s: float = 90):
    """(the first ``event_type`` event, the whole history) once the run records one."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = swf.get_paginator("get_workflow_execution_history").paginate(
            domain=domain, execution=execution
        )
        events = [e for p in pages for e in p["events"]]
        hits = [e for e in events if e["eventType"] == event_type]
        if hits:
            return hits[0], events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{execution['workflowId']!r} never recorded {event_type}: "
                f"{[e['eventType'] for e in events]!r}"
            )
        time.sleep(1)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A RequestCancelExternalWorkflowExecution decision records Initiated and then
    ExternalWorkflowExecutionCancelRequested in the requester, and WorkflowExecutionCancelRequested
    naming the requester in the target, which stays open until its own decider cancels it.
    """
    swf = ctx.client("swf", config=_DECIDER_CFG)
    domain = ctx.unique_name("sim2real-swf-xcan-")
    requester_list = ctx.unique_name("sim2real-req-")
    target_list = ctx.unique_name("sim2real-tgt-")
    wf_type = {"name": "sim2real-canceller", "version": "2024"}

    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    # SWF keeps domains; deprecating is how one is retired.
    ctx.on_cleanup(_quiet_if(lambda: swf.deprecate_domain(name=domain), "DomainDeprecatedFault"))
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultTaskStartToCloseTimeout="60",
        defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(
        _quiet_if(
            lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type),
            "TypeDeprecatedFault",
        )
    )

    target_id = ctx.unique_name("sim2real-target-")
    target_run = swf.start_workflow_execution(
        domain=domain, workflowId=target_id, workflowType=wf_type,
        taskList={"name": target_list},
    )["runId"]
    ctx.on_cleanup(
        _quiet_if(
            lambda: swf.terminate_workflow_execution(domain=domain, workflowId=target_id),
            "UnknownResourceFault",
        )
    )
    requester_id = ctx.unique_name("sim2real-requester-")
    requester_run = swf.start_workflow_execution(
        domain=domain, workflowId=requester_id, workflowType=wf_type,
        taskList={"name": requester_list},
    )["runId"]
    ctx.on_cleanup(
        _quiet_if(
            lambda: swf.terminate_workflow_execution(domain=domain, workflowId=requester_id),
            "UnknownResourceFault",
        )
    )
    target = {"workflowId": target_id, "runId": target_run}
    requester = {"workflowId": requester_id, "runId": requester_run}
    control = ctx.unique_name("ctl-")

    swf.respond_decision_task_completed(
        taskToken=_decision_token(swf, domain, requester_list),
        decisions=[{
            "decisionType": "RequestCancelExternalWorkflowExecution",
            "requestCancelExternalWorkflowExecutionDecisionAttributes": {
                "workflowId": target_id, "runId": target_run, "control": control,
            },
        }],
    )

    delivered, req_events = _await_event(
        swf, domain, requester, "ExternalWorkflowExecutionCancelRequested"
    )
    initiated = [
        e for e in req_events
        if e["eventType"] == "RequestCancelExternalWorkflowExecutionInitiated"
    ]
    assert len(initiated) == 1, f"requester history: {[e['eventType'] for e in req_events]!r}"
    iattrs = initiated[0]["requestCancelExternalWorkflowExecutionInitiatedEventAttributes"]
    assert (iattrs["workflowId"], iattrs.get("runId"), iattrs.get("control")) == (
        target_id, target_run, control
    ), f"initiated event attributes {iattrs!r}"
    dattrs = delivered["externalWorkflowExecutionCancelRequestedEventAttributes"]
    assert dattrs["workflowExecution"] == target, (
        f"cancel-requested event names {dattrs['workflowExecution']!r}, not the target run"
    )
    assert dattrs["initiatedEventId"] == initiated[0]["eventId"], (
        f"initiatedEventId {dattrs['initiatedEventId']!r} vs event {initiated[0]['eventId']!r}"
    )
    assert delivered["eventId"] > initiated[0]["eventId"], "delivery recorded before initiation"

    asked, _ = _await_event(swf, domain, target, "WorkflowExecutionCancelRequested")
    aattrs = asked["workflowExecutionCancelRequestedEventAttributes"]
    assert aattrs.get("externalWorkflowExecution") == requester, (
        f"target's request names {aattrs.get('externalWorkflowExecution')!r}, not the requester"
    )
    assert aattrs.get("externalInitiatedEventId") == initiated[0]["eventId"], (
        f"target's externalInitiatedEventId is {aattrs.get('externalInitiatedEventId')!r}"
    )

    # A cancel request only asks: the target stays open until its decider acts.
    info = swf.describe_workflow_execution(domain=domain, execution=target)["executionInfo"]
    assert info["executionStatus"] == "OPEN", f"target after the request: {info!r}"
    assert info.get("cancelRequested") is True, f"target cancelRequested flag: {info!r}"

    swf.respond_decision_task_completed(
        taskToken=_decision_token(swf, domain, target_list),
        decisions=[{
            "decisionType": "CancelWorkflowExecution",
            "cancelWorkflowExecutionDecisionAttributes": {"details": "honoured"},
        }],
    )
    _await_event(swf, domain, target, "WorkflowExecutionCanceled")
    info = swf.describe_workflow_execution(domain=domain, execution=target)["executionInfo"]
    assert info.get("closeStatus") == "CANCELED", f"target after its decider cancelled: {info!r}"
    still = swf.describe_workflow_execution(domain=domain, execution=requester)["executionInfo"]
    assert still["executionStatus"] == "OPEN", f"requester must be unaffected: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
