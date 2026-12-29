"""decision-poll-identity-over-256-characters-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "decision-poll-identity-over-256-characters-rejected"
GROUP = "task-polling"
SERVICES = ["swf"]

# Domains cannot be deleted, so runs share one and restore it when it reads deprecated.
_DOMAIN = "sim2real-swf-shared"
_LIMIT = 256
# The documented upper bound on a task token's length.
_TOKEN_MAX = 1024


def _adopt_domain(swf) -> None:
    """Make the shared domain REGISTERED: register it if missing, undeprecate it if retired."""
    try:
        state = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        state = None
    try:
        if state is None:
            swf.register_domain(name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1")
        elif state == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # A concurrent run got there first.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise


def _drop_workflow_type(swf, ref: dict) -> None:
    """Deprecate the workflow type, then delete it; either step may already be done."""
    try:
        swf.deprecate_workflow_type(domain=_DOMAIN, workflowType=ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    try:
        swf.delete_workflow_type(domain=_DOMAIN, workflowType=ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _end_run(swf, wid: str, rid: str) -> None:
    """Terminate a run still open; a closed run answers UnknownResourceFault."""
    try:
        swf.terminate_workflow_execution(domain=_DOMAIN, workflowId=wid, runId=rid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _token(task: dict, what: str) -> str:
    """Return the task's token after checking it is a 1-1024 character string."""
    token = task.get("taskToken")
    assert isinstance(token, str) and 1 <= len(token) <= _TOKEN_MAX, (
        f"{what} answered a taskToken of type {type(token).__name__} and length "
        f"{len(token) if isinstance(token, str) else None}, expected a 1-{_TOKEN_MAX} char string"
    )
    return token


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; an answer instead is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _event_types(swf, execution: dict) -> list:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=_DOMAIN, execution=execution
    )
    return [e["eventType"] for page in pages for e in page["events"]]


def _await_pending(ctx, swf, task_list: str) -> int:
    """Read the pending decision count of the list until the scheduled task shows in it."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 120.0))
    while True:
        count = swf.count_pending_decision_tasks(domain=_DOMAIN, taskList={"name": task_list})
        if count["count"] >= 1:
            return count["count"]
        if time.monotonic() > deadline:
            raise AssertionError(f"list {task_list!r} never counted a pending task: {count!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A decision poll whose identity is 257 characters fails with ValidationException and leaves
    the queued task unstarted; a 256-character identity is accepted and recorded on the start event.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_PollForDecisionTask.html
    """
    swf = ctx.client("swf")
    _adopt_domain(swf)
    # An idle decision poll is held up to 60 s; the client waits past that and sends it once.
    poller = ctx.client("swf", config=Config(read_timeout=75, retries={"total_max_attempts": 1}))

    task_list = ctx.unique_name("sim2real-swf-ident-")
    wf = {"name": ctx.unique_name("sim2real-swf-ident-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=_DOMAIN, name=wf["name"], version=wf["version"],
        defaultTaskList={"name": task_list}, defaultChildPolicy="TERMINATE",
        defaultTaskStartToCloseTimeout="120", defaultExecutionStartToCloseTimeout="900",
    )
    ctx.on_cleanup(lambda ref=dict(wf): _drop_workflow_type(swf, ref))
    wid = ctx.unique_name("sim2real-swf-ident-run-")
    rid = swf.start_workflow_execution(domain=_DOMAIN, workflowId=wid, workflowType=wf)["runId"]
    ctx.on_cleanup(lambda w=wid, r=rid: _end_run(swf, w, r))
    assert isinstance(rid, str) and 1 <= len(rid) <= 64, f"runId {rid!r} is not 1-64 chars"
    execution = {"workflowId": wid, "runId": rid}
    _await_pending(ctx, swf, task_list)

    stem = "decider-host-"
    too_long = (stem * 30)[: _LIMIT + 1]
    got = _refusal(lambda: poller.poll_for_decision_task(
        domain=_DOMAIN, taskList={"name": task_list}, identity=too_long
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'identity' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}",
    ), f"a {len(too_long)}-character identity was refused with {got!r}"

    kinds = _event_types(swf, execution)
    assert kinds == ["WorkflowExecutionStarted", "DecisionTaskScheduled"], (
        f"after the refused poll the history reads {kinds!r}; no decision task should have started"
    )
    still = swf.count_pending_decision_tasks(domain=_DOMAIN, taskList={"name": task_list})
    assert still["count"] == 1, f"after the refused poll the list counts {still['count']!r} tasks"

    at_limit = too_long[:_LIMIT]
    task = poller.poll_for_decision_task(
        domain=_DOMAIN, taskList={"name": task_list}, identity=at_limit
    )
    token = _token(task, f"the poll with a {len(at_limit)}-character identity")
    assert task["workflowExecution"] == execution, (
        f"the poll with a {len(at_limit)}-character identity answered a task for "
        f"{task.get('workflowExecution')!r}"
    )
    swf.respond_decision_task_completed(taskToken=token, decisions=[{
        "decisionType": "CompleteWorkflowExecution",
        "completeWorkflowExecutionDecisionAttributes": {"result": "identified"},
    }])
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=_DOMAIN, execution=execution
    )
    started = [e for page in pages for e in page["events"] if e["eventType"] == "DecisionTaskStarted"]
    assert len(started) == 1, f"the history holds {len(started)} DecisionTaskStarted events"
    recorded = started[0]["decisionTaskStartedEventAttributes"].get("identity")
    assert recorded == at_limit, (
        f"the start event records identity of length {len(recorded or '')}, expected the "
        f"{len(at_limit)}-character identity the poll sent"
    )
    info = swf.describe_workflow_execution(domain=_DOMAIN, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "COMPLETED"), (
        f"the run reads {info['executionStatus']!r}/{info.get('closeStatus')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
