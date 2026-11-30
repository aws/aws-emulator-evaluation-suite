"""signal-during-decision-task-fails-complete-workflow-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "signal-during-decision-task-fails-complete-workflow-rejected"
GROUP = "decisions"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A signal recorded while a decision task is in flight makes that task's CompleteWorkflowExecution
    fail with UNHANDLED_DECISION; the run stays open and the same close on the next task completes it.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_Decision.html
    """
    swf = ctx.client("swf", config=Config(read_timeout=75))
    domain = _adopt_domain(swf)
    lane = ctx.unique_name("sim2real-swf-sigclose-lane-")
    kind = {"name": ctx.unique_name("sim2real-swf-sigclose-type-"), "version": "v1"}
    swf.register_workflow_type(domain=domain, **kind)
    ctx.on_cleanup(lambda: _retire_workflow_type(swf, domain, kind))

    workflow_id = ctx.unique_name("sim2real-swf-sigclose-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=kind, taskList={"name": lane},
        executionStartToCloseTimeout="600", taskStartToCloseTimeout="120", childPolicy="TERMINATE",
    )["runId"]
    execution = {"workflowId": workflow_id, "runId": run_id}
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id),
        "UnknownResourceFault"))

    first = _take_decision_task(swf, domain, lane)
    assert first["workflowExecution"] == execution, (
        f"first decision task belongs to {first['workflowExecution']!r}, expected {execution!r}")

    # The signal lands after the decider received its task and before it answers.
    swf.signal_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id,
                                  signalName="late-arrival", input="payload-7")
    close = {"decisionType": "CompleteWorkflowExecution",
             "completeWorkflowExecutionDecisionAttributes": {"result": "done-after-signal"}}
    swf.respond_decision_task_completed(taskToken=first["taskToken"], decisions=[close])

    second = _take_decision_task(swf, domain, lane)
    fresh = [e for e in second["events"] if e["eventId"] > first["startedEventId"]]
    fresh_types = [e["eventType"] for e in fresh]
    assert "CompleteWorkflowExecutionFailed" in fresh_types, (
        f"no CompleteWorkflowExecutionFailed after the blocked close; new events {fresh_types!r}")
    assert "WorkflowExecutionCompleted" not in fresh_types, (
        f"the blocked close still completed the run: {fresh_types!r}")
    signaled = next(e for e in fresh if e["eventType"] == "WorkflowExecutionSignaled")
    sig_attrs = signaled["workflowExecutionSignaledEventAttributes"]
    assert (sig_attrs["signalName"], sig_attrs.get("input")) == ("late-arrival", "payload-7"), (
        f"signal recorded as {sig_attrs!r}")
    completed = next(e for e in fresh if e["eventType"] == "DecisionTaskCompleted")
    failed = next(e for e in fresh if e["eventType"] == "CompleteWorkflowExecutionFailed")
    attrs = failed["completeWorkflowExecutionFailedEventAttributes"]
    assert attrs["cause"] == "UNHANDLED_DECISION", (
        f"CompleteWorkflowExecutionFailed.cause was {attrs['cause']!r}, expected 'UNHANDLED_DECISION'")
    assert attrs["decisionTaskCompletedEventId"] == completed["eventId"], (
        f"failure points at decision event {attrs['decisionTaskCompletedEventId']!r}, "
        f"expected {completed['eventId']!r}")
    assert signaled["eventId"] < completed["eventId"] < failed["eventId"], (
        f"event ids out of order: signaled {signaled['eventId']!r}, decision completed "
        f"{completed['eventId']!r}, close failed {failed['eventId']!r}")

    info = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert info["executionStatus"] == "OPEN", (
        f"executionStatus after the blocked close was {info['executionStatus']!r}, expected 'OPEN'")

    # Control: the identical close, sent on the task that saw the signal, closes the run.
    swf.respond_decision_task_completed(taskToken=second["taskToken"], decisions=[close])
    info = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "COMPLETED"), (
        f"after the second close the run was {info['executionStatus']!r}/{info.get('closeStatus')!r}")
    history = swf.get_workflow_execution_history(
        domain=domain, execution=execution, reverseOrder=True, maximumPageSize=1)["events"]
    assert history[0]["eventType"] == "WorkflowExecutionCompleted", (
        f"last history event was {history[0]['eventType']!r}")
    result = history[0]["workflowExecutionCompletedEventAttributes"].get("result")
    assert result == "done-after-signal", f"completion result was {result!r}"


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
