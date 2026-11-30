"""list-closed-executions-reports-canceled-close-status."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-closed-executions-reports-canceled-close-status"
GROUP = "visibility"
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


def _closed(swf, since: float, **filters) -> dict:
    """workflowId -> closeStatus over every page of ListClosedWorkflowExecutions."""
    found, token = {}, None
    while True:
        kw = {"nextPageToken": token} if token else {}
        page = swf.list_closed_workflow_executions(
            domain=_DOMAIN, startTimeFilter={"oldestDate": since}, **filters, **kw,
        )
        for info in page["executionInfos"]:
            found[info["execution"]["workflowId"]] = info.get("closeStatus")
        token = page.get("nextPageToken")
        if not token:
            return found


def _until(read, ok, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read gave {value!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An execution its decider closes with CancelWorkflowExecution after a cancel request is
    listed closed with closeStatus CANCELED, under closeStatusFilter CANCELED and not COMPLETED.
    """
    swf = ctx.client("swf", config=Config(read_timeout=75))
    _ensure_domain(swf)
    since = time.time() - 300

    wf_type = {"name": ctx.unique_name("sim2real-swf-clstype-"), "version": _VERSION}
    swf.register_workflow_type(
        domain=_DOMAIN, name=wf_type["name"], version=_VERSION,
        defaultTaskStartToCloseTimeout="120", defaultExecutionStartToCloseTimeout="900",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _drop_workflow_type(swf, wf_type))

    runs = {}
    for role in ("cancel", "finish"):
        wid = ctx.unique_name(f"sim2real-swf-cls-{role}-")
        tl = ctx.unique_name(f"sim2real-swf-cls-{role}-tl-")
        rid = swf.start_workflow_execution(
            domain=_DOMAIN, workflowId=wid, workflowType=wf_type, taskList={"name": tl},
        )["runId"]
        ctx.on_cleanup(lambda w=wid, r=rid: _terminate(swf, w, r))
        runs[role] = (wid, rid, tl)
    canceled_id, canceled_run, cancel_tl = runs["cancel"]
    finished_id, _, finish_tl = runs["finish"]
    wait = min(120.0, ctx.time_left() / 6)

    swf.request_cancel_workflow_execution(domain=_DOMAIN, workflowId=canceled_id, runId=canceled_run)
    # The decider closes the run once its history shows the cancel request; a decision task taken
    # before the request reached the history is answered with no decisions.
    for _ in range(3):
        task = _decision_task(swf, cancel_tl, wait)
        kinds = {e["eventType"] for e in task["events"]}
        if "WorkflowExecutionCancelRequested" in kinds:
            swf.respond_decision_task_completed(taskToken=task["taskToken"], decisions=[
                {"decisionType": "CancelWorkflowExecution",
                 "cancelWorkflowExecutionDecisionAttributes": {"details": "stopped on request"}}])
            break
        swf.respond_decision_task_completed(taskToken=task["taskToken"], decisions=[])
    else:
        raise AssertionError("no decision task carried the cancel request in three tries")

    task = _decision_task(swf, finish_tl, wait)
    swf.respond_decision_task_completed(taskToken=task["taskToken"], decisions=[
        {"decisionType": "CompleteWorkflowExecution",
         "completeWorkflowExecutionDecisionAttributes": {"result": "ok"}}])

    execution = {"workflowId": canceled_id, "runId": canceled_run}
    info = swf.describe_workflow_execution(domain=_DOMAIN, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "CANCELED"), (
        f"the canceled run described as {(info['executionStatus'], info.get('closeStatus'))!r}"
    )
    last = swf.get_workflow_execution_history(
        domain=_DOMAIN, execution=execution, reverseOrder=True, maximumPageSize=1,
    )["events"][0]
    assert last["eventType"] == "WorkflowExecutionCanceled", f"last event was {last['eventType']!r}"
    assert last["workflowExecutionCanceledEventAttributes"].get("details") == "stopped on request", (
        f"canceled event attributes were {last['workflowExecutionCanceledEventAttributes']!r}"
    )

    by_id = _until(
        lambda: _closed(swf, since, executionFilter={"workflowId": canceled_id}),
        lambda found: canceled_id in found, wait, "the canceled run appearing in the closed listing",
    )
    assert by_id == {canceled_id: "CANCELED"}, f"listing by workflow id gave {by_id!r}"

    canceled = _until(
        lambda: _closed(swf, since, closeStatusFilter={"status": "CANCELED"}),
        lambda found: canceled_id in found, wait, "closeStatusFilter CANCELED listing the run",
    )
    assert canceled[canceled_id] == "CANCELED", f"closeStatus was {canceled[canceled_id]!r}"
    assert set(canceled.values()) == {"CANCELED"}, (
        f"closeStatusFilter CANCELED returned close statuses {sorted(set(canceled.values()))!r}"
    )

    completed = _until(
        lambda: _closed(swf, since, closeStatusFilter={"status": "COMPLETED"}),
        lambda found: finished_id in found, wait, "closeStatusFilter COMPLETED listing the twin",
    )
    assert canceled_id not in completed, "closeStatusFilter COMPLETED listed the canceled run"
    assert finished_id not in canceled, "closeStatusFilter CANCELED listed the completed twin"
    assert completed[finished_id] == "COMPLETED", f"the twin's closeStatus was {completed[finished_id]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
