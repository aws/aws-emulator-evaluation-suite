"""schedule-lambda-duplicate-id-fails-in-history."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-lambda-duplicate-id-fails-in-history"
GROUP = "lambda-task"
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Two ScheduleLambdaFunction decisions sharing one id in a decision task schedule the first and
    record ScheduleLambdaFunctionFailed (ID_ALREADY_IN_USE) for the second; a distinct id schedules.
    """
    swf = ctx.client("swf", config=Config(read_timeout=75))
    _ensure_domain(swf)

    wf_type = {"name": ctx.unique_name("sim2real-swf-lamtype-"), "version": _VERSION}
    swf.register_workflow_type(
        domain=_DOMAIN, name=wf_type["name"], version=_VERSION,
        defaultTaskStartToCloseTimeout="120", defaultExecutionStartToCloseTimeout="900",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _drop_workflow_type(swf, wf_type))

    decider_tl = ctx.unique_name("sim2real-swf-lam-tl-")
    workflow_id = ctx.unique_name("sim2real-swf-lam-")
    # No lambdaRole: no function is ever invoked, so the decision outcomes alone are graded.
    run_id = swf.start_workflow_execution(
        domain=_DOMAIN, workflowId=workflow_id, workflowType=wf_type,
        taskList={"name": decider_tl},
    )["runId"]
    ctx.on_cleanup(lambda: _terminate(swf, workflow_id, run_id))
    execution = {"workflowId": workflow_id, "runId": run_id}
    function = ctx.unique_name("sim2real-swf-fn-")

    def lam(fid: str) -> dict:
        return {"decisionType": "ScheduleLambdaFunction",
                "scheduleLambdaFunctionDecisionAttributes": {
                    "id": fid, "name": function, "input": "{}", "startToCloseTimeout": "60"}}

    wait = min(120.0, ctx.time_left() / 3)
    task = _decision_task(swf, decider_tl, wait)
    swf.respond_decision_task_completed(
        taskToken=task["taskToken"], decisions=[lam("dup-id"), lam("dup-id"), lam("solo-id")],
    )

    events = _history_until(
        swf, execution,
        lambda evs: any(e["eventType"] == "ScheduleLambdaFunctionFailed" for e in evs),
        wait,
    )
    completed = [e["eventId"] for e in events if e["eventType"] == "DecisionTaskCompleted"]
    assert len(completed) == 1, f"expected one DecisionTaskCompleted, saw {completed!r}"

    failed = [e["scheduleLambdaFunctionFailedEventAttributes"] for e in events
              if e["eventType"] == "ScheduleLambdaFunctionFailed"]
    assert len(failed) == 1, f"expected one ScheduleLambdaFunctionFailed, got {failed!r}"
    assert (failed[0]["id"], failed[0]["cause"]) == ("dup-id", "ID_ALREADY_IN_USE"), (
        f"ScheduleLambdaFunctionFailed id/cause were {(failed[0]['id'], failed[0]['cause'])!r}"
    )
    assert failed[0]["name"] == function, "the failure did not name the scheduled function"
    assert failed[0]["decisionTaskCompletedEventId"] == completed[0], (
        f"the failure linked decision event {failed[0]['decisionTaskCompletedEventId']!r}, "
        f"expected {completed[0]!r}"
    )

    # Positive control: the first use of the id and the distinct id were each scheduled once.
    scheduled = sorted(e["lambdaFunctionScheduledEventAttributes"]["id"] for e in events
                       if e["eventType"] == "LambdaFunctionScheduled")
    assert scheduled == ["dup-id", "solo-id"], f"scheduled lambda ids were {scheduled!r}"

    info = swf.describe_workflow_execution(domain=_DOMAIN, execution=execution)
    assert info["executionInfo"]["executionStatus"] == "OPEN", (
        f"execution status was {info['executionInfo']['executionStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
