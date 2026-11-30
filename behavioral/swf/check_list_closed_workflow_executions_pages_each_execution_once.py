"""list-closed-workflow-executions-pages-each-execution-once."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-closed-workflow-executions-pages-each-execution-once"
GROUP = "visibility"
SERVICES = ["swf"]

_RUNS = 3
_MAX_PAGES = 10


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


def _remove_type(swf, domain: str, wf_type: dict) -> None:
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    swf.delete_workflow_type(domain=domain, workflowType=wf_type)


def _terminate(swf, domain: str, wid: str, rid: str):
    return lambda: swf.terminate_workflow_execution(domain=domain, workflowId=wid, runId=rid)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListClosedWorkflowExecutions walked one execution per page returns each closed run once,
    most recently started first as the unpaged listing does, and its last page has no token.
    """
    swf = ctx.client("swf")
    domain = ctx.unique_name("sim2real-swf-closedpg-")
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain), "UnknownResourceFault"))

    wf_type = {"name": ctx.unique_name("sim2real-closedpg-wf-"), "version": "a"}
    swf.register_workflow_type(
        domain=domain,
        defaultTaskList={"name": ctx.unique_name("sim2real-closedpg-tl-")},
        defaultTaskStartToCloseTimeout="60",
        defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
        **wf_type,
    )
    ctx.on_cleanup(_teardown(lambda: _remove_type(swf, domain, wf_type), "UnknownResourceFault"))

    since = datetime.now(timezone.utc) - timedelta(hours=1)
    started = []
    for n in range(_RUNS):
        wid = ctx.unique_name(f"sim2real-closedpg-{n}-")
        rid = swf.start_workflow_execution(domain=domain, workflowId=wid, workflowType=wf_type)[
            "runId"
        ]
        ctx.on_cleanup(_teardown(_terminate(swf, domain, wid, rid), "UnknownResourceFault"))
        _terminate(swf, domain, wid, rid)()
        started.append(wid)
    newest_first = list(reversed(started))

    query = {"domain": domain, "startTimeFilter": {"oldestDate": since}, "typeFilter": wf_type}

    # Closed-execution visibility is eventually consistent: wait for all runs to be listed.
    deadline = time.monotonic() + min(120.0, (ctx.time_left() or 150.0) - 30.0)
    while True:
        whole = swf.list_closed_workflow_executions(**query)
        unpaged = [i["execution"]["workflowId"] for i in whole["executionInfos"]]
        if sorted(unpaged) == sorted(started):
            break
        assert time.monotonic() < deadline, (
            f"closed listing still shows {len(unpaged)} of {_RUNS} terminated runs"
        )
        time.sleep(2)
    assert "nextPageToken" not in whole, f"three runs overflowed a default page: {whole!r}"
    assert unpaged == newest_first, (
        f"unpaged listing order {unpaged!r} is not newest start first {newest_first!r}"
    )

    pages = [swf.list_closed_workflow_executions(maximumPageSize=1, **query)]
    while "nextPageToken" in pages[-1]:
        assert len(pages) < _MAX_PAGES, f"listing still paging after {len(pages)} pages"
        pages.append(
            swf.list_closed_workflow_executions(
                maximumPageSize=1, nextPageToken=pages[-1]["nextPageToken"], **query
            )
        )
    sizes = [len(p["executionInfos"]) for p in pages]
    assert all(s <= 1 for s in sizes), f"pages of at most one held {sizes!r} executions"
    paged = [i["execution"]["workflowId"] for p in pages for i in p["executionInfos"]]
    assert paged == unpaged, f"paged walk {paged!r} differs from the unpaged listing {unpaged!r}"
    statuses = {i["closeStatus"] for p in pages for i in p["executionInfos"]}
    assert statuses == {"TERMINATED"}, f"listed close statuses were {statuses!r}, all TERMINATED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
