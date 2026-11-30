"""failed-execution-listed-under-failed-close-status."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failed-execution-listed-under-failed-close-status"
GROUP = "visibility"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"


def _domain(swf) -> str:
    """The account's long-lived workflow domain; SWF offers no way to delete a domain."""
    try:
        info = swf.describe_domain(name=_DOMAIN)["domainInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        info = None
    try:
        if info is None:
            swf.register_domain(
                name=_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real:infra", "value": "swf-shared"}],
            )
        elif info["status"] == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # Another caller registered or restored it between the read and the write.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _retire_type(swf, domain: str, wf_type: dict) -> None:
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    try:
        swf.delete_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _terminate(swf, domain: str, workflow_id: str) -> None:
    try:
        swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _decide(ctx, swf, domain: str, task_list: str, decision: dict) -> None:
    """Answer the next decision task on ``task_list`` with ``decision``."""
    while ctx.time_left() > 70:
        task = swf.poll_for_decision_task(domain=domain, taskList={"name": task_list})
        if task.get("taskToken"):
            swf.respond_decision_task_completed(taskToken=task["taskToken"], decisions=[decision])
            return
    raise AssertionError(f"no decision task arrived on task list {task_list!r}")


def _ids_with_status(swf, domain: str, status: str, oldest, ours: set[str]) -> dict[str, str]:
    """Our workflow ids listed under ``status``, mapped to the closeStatus each entry reports."""
    pages = swf.get_paginator("list_closed_workflow_executions").paginate(
        domain=domain, startTimeFilter={"oldestDate": oldest}, closeStatusFilter={"status": status}
    )
    return {
        info["execution"]["workflowId"]: info["closeStatus"]
        for page in pages
        for info in page["executionInfos"]
        if info["execution"]["workflowId"] in ours
    }


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An execution its decider fails is listed under the FAILED close-status filter with closeStatus
    FAILED, a sibling that completes is listed only under COMPLETED, and counting closed executions
    by the failed one's workflow id gives 1.
    """
    swf = ctx.client("swf")
    domain = _domain(swf)
    tasks = ctx.unique_name("sim2real-fcs-tl-")
    wf_type = {"name": ctx.unique_name("sim2real-fcs-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultTaskList={"name": tasks},
        defaultTaskStartToCloseTimeout="30",
        defaultExecutionStartToCloseTimeout="300",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _retire_type(swf, domain, wf_type))
    oldest = time.time() - 300

    failing = ctx.unique_name("sim2real-fcs-fail-")
    swf.start_workflow_execution(domain=domain, workflowId=failing, workflowType=wf_type)
    ctx.on_cleanup(lambda: _terminate(swf, domain, failing))
    _decide(ctx, swf, domain, tasks, {
        "decisionType": "FailWorkflowExecution",
        "failWorkflowExecutionDecisionAttributes": {"reason": "payment declined"},
    })

    completing = ctx.unique_name("sim2real-fcs-done-")
    swf.start_workflow_execution(domain=domain, workflowId=completing, workflowType=wf_type)
    ctx.on_cleanup(lambda: _terminate(swf, domain, completing))
    _decide(ctx, swf, domain, tasks, {
        "decisionType": "CompleteWorkflowExecution",
        "completeWorkflowExecutionDecisionAttributes": {"result": "paid"},
    })

    ours = {failing, completing}
    deadline = time.monotonic() + 90
    while True:
        under_failed = _ids_with_status(swf, domain, "FAILED", oldest, ours)
        under_completed = _ids_with_status(swf, domain, "COMPLETED", oldest, ours)
        if (failing in under_failed and completing in under_completed) or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert under_failed == {failing: "FAILED"}, (
        f"the FAILED filter listed {sorted(under_failed.items())!r} of our executions; "
        "expected only the failed one, reporting FAILED"
    )
    assert under_completed == {completing: "COMPLETED"}, (
        f"the COMPLETED filter listed {sorted(under_completed.items())!r} of our executions; "
        "expected only the completed one, reporting COMPLETED"
    )
    def count_failed_id() -> int:
        return swf.count_closed_workflow_executions(
            domain=domain,
            startTimeFilter={"oldestDate": oldest},
            executionFilter={"workflowId": failing},
        )["count"]

    counted = count_failed_id()
    while counted != 1 and time.monotonic() < deadline + 30:
        time.sleep(2)
        counted = count_failed_id()
    assert counted == 1, f"counting the failed workflow id gave {counted!r}, expected 1"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
