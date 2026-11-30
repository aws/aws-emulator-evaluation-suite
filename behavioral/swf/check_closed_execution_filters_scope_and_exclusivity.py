"""closed-execution-filters-scope-and-exclusivity."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "closed-execution-filters-scope-and-exclusivity"
GROUP = "visibility"
SERVICES = ["swf"]

_SHARED_DOMAIN = "sim2real-swf-shared"
_WF_VERSION = "1.0"

_LIST_EXCLUSIVE_FILTER = (
    "ValidationException",
    "Cannot specify more than one exclusive filters in the same query: "
    "[WorkflowTypeFilter, CloseStatusFilter]",
)
_COUNT_EXCLUSIVE_FILTER = _LIST_EXCLUSIVE_FILTER


def expect_error(fn, code, message):
    """Assert ``fn`` raises exactly ``(code, message)``; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        actual = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        assert actual == (code, message), f"expected {(code, message)!r}, got {actual!r}"
        return
    raise AssertionError(f"expected {(code, message)!r}, but the call succeeded: {result!r}")


def _shared_domain(ctx) -> str:
    """The account's shared SWF domain, registered if absent and never deprecated here: SWF has
    no DeleteDomain, and a deprecated domain still counts toward the registered-domain quota."""
    swf = ctx.client("swf")
    try:
        status = swf.describe_domain(name=_SHARED_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_SHARED_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real:infra", "value": "swf-shared"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_SHARED_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _SHARED_DOMAIN


def _delete_workflow_type(swf, domain: str, type_ref: dict) -> None:
    """Teardown: deprecate then delete a workflow type the shared domain would otherwise keep;
    already deprecated or gone is fine."""
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=type_ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    try:
        swf.delete_workflow_type(domain=domain, workflowType=type_ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _register_type(ctx, domain: str, prefix: str, task_list: str) -> dict:
    swf = ctx.client("swf")
    name = ctx.unique_name(prefix)
    type_ref = {"name": name, "version": _WF_VERSION}
    swf.register_workflow_type(
        domain=domain,
        name=name,
        version=_WF_VERSION,
        defaultTaskList={"name": task_list},
        defaultTaskStartToCloseTimeout="30",
        defaultExecutionStartToCloseTimeout="300",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _delete_workflow_type(swf, domain, type_ref))
    return type_ref


def _safe_terminate(swf, domain: str, workflow_id: str) -> None:
    try:
        swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float = 1.0, description: str):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not reached within {timeout_s}s; last seen: {last!r}")


def _paginate_workflow_ids(swf, **kwargs) -> set[str]:
    ids: set[str] = set()
    call_kwargs = dict(kwargs)
    while True:
        page = swf.list_closed_workflow_executions(**call_kwargs)
        ids.update(info["execution"]["workflowId"] for info in page["executionInfos"])
        token = page.get("nextPageToken")
        if not token:
            return ids
        call_kwargs["nextPageToken"] = token


def _settled(probe, expected, what: str):
    """Poll an eventually consistent List/Count read until it equals ``expected``; return it."""
    return _poll_until(
        probe, lambda value: value == expected, timeout_s=60, interval_s=2,
        description=f"{what} reaching {expected!r}",
    )


# timing:real-time — workflow: 1 s https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-timeout-types.html
@tags(
    "axis:rejection", "cap:c2", "concern:data-plane",
    "concern:negative-classes", "dp:api", "plane:data", "timing:real-time",
)
def run(ctx) -> None:
    """ListClosedWorkflowExecutions/CountClosedWorkflowExecutions scope typeFilter and
    executionFilter to exactly the closed executions they name, report each closed execution
    under its real close status, and refuse typeFilter combined with closeStatusFilter."""
    swf = ctx.client("swf")
    domain = _shared_domain(ctx)
    task_list = ctx.unique_name("sim2real-cefsx-tl-")

    type_a = _register_type(ctx, domain, "sim2real-cefsx-wta-", task_list)
    type_b = _register_type(ctx, domain, "sim2real-cefsx-wtb-", task_list)

    oldest = time.time() - 5

    wf_terminated_a = ctx.unique_name("sim2real-cefsx-term-a-")
    ctx.on_cleanup(lambda: _safe_terminate(swf, domain, wf_terminated_a))
    run_terminated_a = swf.start_workflow_execution(
        domain=domain, workflowId=wf_terminated_a, workflowType=type_a,
        taskList={"name": task_list}, executionStartToCloseTimeout="300",
        taskStartToCloseTimeout="30", childPolicy="TERMINATE",
    )["runId"]
    swf.terminate_workflow_execution(domain=domain, workflowId=wf_terminated_a, runId=run_terminated_a)

    wf_terminated_b = ctx.unique_name("sim2real-cefsx-term-b-")
    ctx.on_cleanup(lambda: _safe_terminate(swf, domain, wf_terminated_b))
    run_terminated_b = swf.start_workflow_execution(
        domain=domain, workflowId=wf_terminated_b, workflowType=type_b,
        taskList={"name": task_list}, executionStartToCloseTimeout="300",
        taskStartToCloseTimeout="30", childPolicy="TERMINATE",
    )["runId"]
    swf.terminate_workflow_execution(domain=domain, workflowId=wf_terminated_b, runId=run_terminated_b)

    wf_timed_out = ctx.unique_name("sim2real-cefsx-timeout-a-")
    ctx.on_cleanup(lambda: _safe_terminate(swf, domain, wf_timed_out))
    run_timed_out = swf.start_workflow_execution(
        domain=domain, workflowId=wf_timed_out, workflowType=type_a,
        taskList={"name": task_list}, executionStartToCloseTimeout="1",
        taskStartToCloseTimeout="30", childPolicy="TERMINATE",
    )["runId"]

    own_ids = {wf_terminated_a, wf_terminated_b, wf_timed_out}

    timed_info = _poll_until(
        lambda: swf.describe_workflow_execution(
            domain=domain, execution={"workflowId": wf_timed_out, "runId": run_timed_out}
        )["executionInfo"],
        lambda info: info["executionStatus"] == "CLOSED",
        timeout_s=60, interval_s=2, description="the 1-second-timeout execution closes",
    )
    assert timed_info["closeStatus"] == "TIMED_OUT", (
        f"expected the expired execution to close TIMED_OUT, found {timed_info['closeStatus']!r}"
    )

    # typeFilter: List and Count scope exactly to closed executions of the named type. Each
    # type name is minted fresh by this run, so the match is exact, not just a superset.
    ids_a = _settled(lambda: _paginate_workflow_ids(
        swf, domain=domain, startTimeFilter={"oldestDate": oldest}, typeFilter=type_a
    ), {wf_terminated_a, wf_timed_out}, "ListClosed typeFilter A")
    assert ids_a == {wf_terminated_a, wf_timed_out}, (
        f"typeFilter={type_a!r} listed {sorted(ids_a)}, expected exactly the type-A executions"
    )
    ids_b = _settled(lambda: _paginate_workflow_ids(
        swf, domain=domain, startTimeFilter={"oldestDate": oldest}, typeFilter=type_b
    ), {wf_terminated_b}, "ListClosed typeFilter B")
    assert ids_b == {wf_terminated_b}, (
        f"typeFilter={type_b!r} listed {sorted(ids_b)}, expected exactly the type-B execution"
    )

    count_a = _settled(lambda: swf.count_closed_workflow_executions(
        domain=domain, startTimeFilter={"oldestDate": oldest}, typeFilter=type_a
    )["count"], 2, "CountClosed typeFilter A")
    assert count_a == 2, f"typeFilter={type_a!r} counted {count_a}, expected exactly 2"
    count_b = _settled(lambda: swf.count_closed_workflow_executions(
        domain=domain, startTimeFilter={"oldestDate": oldest}, typeFilter=type_b
    )["count"], 1, "CountClosed typeFilter B")
    assert count_b == 1, f"typeFilter={type_b!r} counted {count_b}, expected exactly 1"

    # executionFilter: List and Count scope exactly to the one named workflowId (each is a
    # fresh unique name, so no other execution in the domain can share it).
    exec_filter = {"workflowId": wf_terminated_a}
    exec_ids = _settled(lambda: _paginate_workflow_ids(
        swf, domain=domain, startTimeFilter={"oldestDate": oldest}, executionFilter=exec_filter
    ), {wf_terminated_a}, "ListClosed executionFilter")
    assert exec_ids == {wf_terminated_a}, (
        f"executionFilter={exec_filter!r} listed {sorted(exec_ids)}, expected exactly that workflowId"
    )
    exec_count = _settled(lambda: swf.count_closed_workflow_executions(
        domain=domain, startTimeFilter={"oldestDate": oldest}, executionFilter=exec_filter
    )["count"], 1, "CountClosed executionFilter")
    assert exec_count == 1, f"executionFilter={exec_filter!r} counted {exec_count}, expected exactly 1"

    # closeStatusFilter: among this run's own closed ids, exactly the ones that closed under a
    # status fall under that status's filter. The shared domain may also carry other concurrent
    # runs' closed executions, so only this run's own ids are graded here.
    terminated_ids = _settled(lambda: _paginate_workflow_ids(
        swf, domain=domain, startTimeFilter={"oldestDate": oldest},
        closeStatusFilter={"status": "TERMINATED"},
    ) & own_ids, {wf_terminated_a, wf_terminated_b}, "ListClosed TERMINATED (own ids)")
    assert terminated_ids == {wf_terminated_a, wf_terminated_b}, (
        f"closeStatusFilter=TERMINATED reported {sorted(terminated_ids & own_ids)} of this run's "
        f"own ids, expected exactly the two terminated ones"
    )
    timed_out_ids = _settled(lambda: _paginate_workflow_ids(
        swf, domain=domain, startTimeFilter={"oldestDate": oldest},
        closeStatusFilter={"status": "TIMED_OUT"},
    ) & own_ids, {wf_timed_out}, "ListClosed TIMED_OUT (own ids)")
    assert timed_out_ids == {wf_timed_out}, (
        f"closeStatusFilter=TIMED_OUT reported {sorted(timed_out_ids & own_ids)} of this run's "
        f"own ids, expected exactly the one that timed out"
    )

    # Exclusive filters: typeFilter and closeStatusFilter together are refused on both
    # operations; the single-filter calls above are the positive control for each.
    expect_error(
        lambda: swf.list_closed_workflow_executions(
            domain=domain, startTimeFilter={"oldestDate": oldest},
            typeFilter=type_a, closeStatusFilter={"status": "TERMINATED"},
        ),
        *_LIST_EXCLUSIVE_FILTER,
    )
    expect_error(
        lambda: swf.count_closed_workflow_executions(
            domain=domain, startTimeFilter={"oldestDate": oldest},
            typeFilter=type_a, closeStatusFilter={"status": "TERMINATED"},
        ),
        *_COUNT_EXCLUSIVE_FILTER,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
