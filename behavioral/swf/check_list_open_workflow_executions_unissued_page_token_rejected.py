"""list-open-workflow-executions-unissued-page-token-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-open-workflow-executions-unissued-page-token-rejected"
GROUP = "visibility"
SERVICES = ["swf"]

_UNISSUED = "b3Blbi1saXN0aW5nLWZvcmdlZC10b2tlbg"
_EXPECTED = ("ValidationException", "Invalid token")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(call):
    """The (code, message) pair ``call`` is refused with; an accepted call raises instead."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the listing accepted the request and returned {outcome!r}")


def _clear_type(swf, domain: str, wf_type: dict) -> None:
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    swf.delete_workflow_type(domain=domain, workflowType=wf_type)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListOpenWorkflowExecutions refuses a nextPageToken it never issued with ValidationException,
    while the token it did issue still returns the remaining open execution.
    """
    swf = ctx.client("swf")
    domain = ctx.unique_name("sim2real-swf-opentok-")
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain), "UnknownResourceFault"))

    wf_type = {"name": ctx.unique_name("sim2real-opentok-wf-"), "version": "r1"}
    swf.register_workflow_type(
        domain=domain,
        defaultTaskList={"name": ctx.unique_name("sim2real-opentok-tl-")},
        defaultTaskStartToCloseTimeout="60",
        defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
        **wf_type,
    )
    ctx.on_cleanup(_teardown(lambda: _clear_type(swf, domain, wf_type), "UnknownResourceFault"))

    since = datetime.now(timezone.utc) - timedelta(hours=1)
    opened = set()
    for label in ("left", "right"):
        wid = ctx.unique_name(f"sim2real-opentok-{label}-")
        rid = swf.start_workflow_execution(domain=domain, workflowId=wid, workflowType=wf_type)[
            "runId"
        ]
        ctx.on_cleanup(
            _teardown(
                lambda w=wid, r=rid: swf.terminate_workflow_execution(
                    domain=domain, workflowId=w, runId=r
                ),
                "UnknownResourceFault",
            )
        )
        opened.add(wid)

    def listing(token=None):
        extra = {"nextPageToken": token} if token is not None else {}
        return swf.list_open_workflow_executions(
            domain=domain, startTimeFilter={"oldestDate": since}, maximumPageSize=1, **extra
        )

    # Open-execution visibility is eventually consistent: wait until the first page is full
    # and points at a second one.
    deadline = time.monotonic() + min(120.0, (ctx.time_left() or 150.0) - 30.0)
    while True:
        first = listing()
        if first["executionInfos"] and first.get("nextPageToken"):
            break
        assert time.monotonic() < deadline, f"two open runs never filled two pages: {first!r}"
        time.sleep(2)

    got = _rejection(lambda: listing(_UNISSUED))
    assert got == _EXPECTED, f"an unissued page token gave {got!r}, expected {_EXPECTED!r}"

    second = listing(first["nextPageToken"])
    seen = [i["execution"]["workflowId"] for i in first["executionInfos"] + second["executionInfos"]]
    assert sorted(seen) == sorted(opened), (
        f"the issued token's walk listed {seen!r}, expected each of the two open runs once"
    )
    assert "nextPageToken" not in second, f"the last page still carried a token: {second!r}"
    statuses = {i["executionStatus"] for i in first["executionInfos"] + second["executionInfos"]}
    assert statuses == {"OPEN"}, f"listed executions have statuses {statuses!r}, expected OPEN"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
