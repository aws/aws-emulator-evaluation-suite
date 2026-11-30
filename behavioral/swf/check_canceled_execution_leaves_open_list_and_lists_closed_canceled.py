"""canceled-execution-leaves-open-list-and-lists-closed-canceled."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canceled-execution-leaves-open-list-and-lists-closed-canceled"
GROUP = "visibility"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ensure_domain(swf) -> str:
    """Register the domain the check uses when it is absent; domains are never deleted."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real", "value": "swf"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _retire_type(swf, domain: str, ref: dict) -> None:
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    _teardown(lambda: swf.delete_workflow_type(domain=domain, workflowType=ref),
              "UnknownResourceFault")()


def _settle(read, ok, what: str, budget_s: float = 60.0):
    """Re-read ``read()`` until ``ok`` holds for it: the visibility lists are eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _listing(pager, **kwargs) -> dict[str, dict]:
    pages = pager.paginate(**kwargs)
    return {i["execution"]["workflowId"]: i for p in pages for i in p["executionInfos"]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A run closed by a CancelWorkflowExecution decision drops out of ListOpenWorkflowExecutions,
    whose entries carry no closeStatus, and is listed by ListClosed's CANCELED filter only:
    the TERMINATED filter lists a terminated twin run but not the canceled one.
    """
    swf = ctx.client("swf")
    domain = _ensure_domain(swf)
    tag = ctx.unique_name("sim2real-swf-cancel-tag-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)

    wf_type = {"name": ctx.unique_name("sim2real-swf-cancelvis-wf-"), "version": "v1"}
    swf.register_workflow_type(domain=domain, **wf_type)
    ctx.on_cleanup(lambda r=dict(wf_type): _retire_type(swf, domain, r))

    runs: dict[str, dict] = {}
    for role in ("canceled", "kept"):
        wid = ctx.unique_name(f"sim2real-swf-cancelvis-{role}-")
        task_list = ctx.unique_name(f"sim2real-swf-cancelvis-{role}-tl-")
        rid = swf.start_workflow_execution(
            domain=domain, workflowId=wid, workflowType=wf_type, taskList={"name": task_list},
            executionStartToCloseTimeout="900", taskStartToCloseTimeout="60",
            childPolicy="TERMINATE", tagList=[tag],
        )["runId"]
        ctx.on_cleanup(_teardown(
            lambda w=wid, r=rid: swf.terminate_workflow_execution(domain=domain, workflowId=w, runId=r),
            "UnknownResourceFault"))
        runs[role] = {"workflowId": wid, "runId": rid, "taskList": task_list}
    gone, kept = runs["canceled"], runs["kept"]
    gone_exec = {"workflowId": gone["workflowId"], "runId": gone["runId"]}

    open_pager = swf.get_paginator("list_open_workflow_executions")
    both = _settle(
        lambda: _listing(open_pager, domain=domain, startTimeFilter={"oldestDate": since},
                         tagFilter={"tag": tag}),
        lambda v: set(v) == {gone["workflowId"], kept["workflowId"]},
        "both runs listed as open")
    assert all("closeStatus" not in i for i in both.values()), (
        f"open entries carry a closeStatus: {[i.get('closeStatus') for i in both.values()]!r}"
    )

    swf.request_cancel_workflow_execution(domain=domain, workflowId=gone["workflowId"],
                                          runId=gone["runId"])
    # The first decision task already holds the cancel request when it is polled.
    task = swf.poll_for_decision_task(domain=domain, taskList={"name": gone["taskList"]})
    assert task.get("taskToken"), f"no decision task was delivered: {task!r}"
    seen = [e["eventType"] for e in task["events"]]
    assert "WorkflowExecutionCancelRequested" in seen, f"decision task events were {seen!r}"
    swf.respond_decision_task_completed(taskToken=task["taskToken"], decisions=[{
        "decisionType": "CancelWorkflowExecution",
        "cancelWorkflowExecutionDecisionAttributes": {"details": "operator abort"},
    }])

    info = swf.describe_workflow_execution(domain=domain, execution=gone_exec)["executionInfo"]
    got = (info["executionStatus"], info.get("closeStatus"))
    assert got == ("CLOSED", "CANCELED"), f"canceled run reads {got!r}, expected ('CLOSED', 'CANCELED')"

    still_open = _settle(
        lambda: _listing(open_pager, domain=domain, startTimeFilter={"oldestDate": since},
                         tagFilter={"tag": tag}),
        lambda v: gone["workflowId"] not in v,
        "the canceled run leaving the open list")
    assert set(still_open) == {kept["workflowId"]}, (
        f"open list for the tag holds {sorted(still_open)!r}, expected only the kept run"
    )
    entry = still_open[kept["workflowId"]]
    assert (entry["executionStatus"], "closeStatus" in entry) == ("OPEN", False), (
        f"the kept run's open entry is {entry!r}, expected OPEN with no closeStatus"
    )

    closed_pager = swf.get_paginator("list_closed_workflow_executions")
    canceled = _settle(
        lambda: _listing(closed_pager, domain=domain, startTimeFilter={"oldestDate": since},
                         closeStatusFilter={"status": "CANCELED"}),
        lambda v: gone["workflowId"] in v,
        "the canceled run in the CANCELED closed list")
    row = canceled[gone["workflowId"]]
    got = (row["execution"]["runId"] == gone["runId"], row["executionStatus"], row["closeStatus"])
    assert got == (True, "CLOSED", "CANCELED"), f"closed CANCELED entry is {row!r}"
    assert kept["workflowId"] not in canceled, "the still-open run is listed among CANCELED runs"

    swf.terminate_workflow_execution(domain=domain, workflowId=kept["workflowId"],
                                     runId=kept["runId"])
    terminated = _settle(
        lambda: _listing(closed_pager, domain=domain, startTimeFilter={"oldestDate": since},
                         closeStatusFilter={"status": "TERMINATED"}),
        lambda v: kept["workflowId"] in v,
        "the terminated run in the TERMINATED closed list")
    row = terminated[kept["workflowId"]]
    got = (row["execution"]["runId"] == kept["runId"], row["executionStatus"], row["closeStatus"])
    assert got == (True, "CLOSED", "TERMINATED"), f"closed TERMINATED entry is {row!r}"
    assert gone["workflowId"] not in terminated, "the canceled run is also listed as TERMINATED"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
