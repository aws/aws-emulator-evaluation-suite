"""poll-for-decision-task-pages-history-without-gaps-or-repeats."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "poll-for-decision-task-pages-history-without-gaps-or-repeats"
GROUP = "decision-history"
SERVICES = ["swf"]

_PAGE = 3
_SIGNALS = 5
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


def _retire_type(swf, domain: str, wf_type: dict) -> None:
    """Deprecate and delete the registered workflow type."""
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    swf.delete_workflow_type(domain=domain, workflowType=wf_type)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A decision task's history split by maximumPageSize is continued by re-polling with each
    nextPageToken; the pages hold every event exactly once, in order, and the last has no token.
    """
    # A decision poll is a long poll held open up to 60 s, so the socket waits longer.
    swf = ctx.client("swf", config=Config(read_timeout=75))
    domain = ctx.unique_name("sim2real-swf-dtpage-")
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain), "UnknownResourceFault"))

    wf_type = {"name": ctx.unique_name("sim2real-dtpage-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=domain,
        defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
        **wf_type,
    )
    ctx.on_cleanup(_teardown(lambda: _retire_type(swf, domain, wf_type), "UnknownResourceFault"))

    queue = {"name": ctx.unique_name("sim2real-dtpage-q-")}
    wid = ctx.unique_name("sim2real-dtpage-x-")
    rid = swf.start_workflow_execution(
        domain=domain, workflowId=wid, workflowType=wf_type, taskList=queue
    )["runId"]
    execution = {"workflowId": wid, "runId": rid}
    ctx.on_cleanup(
        _teardown(
            lambda: swf.terminate_workflow_execution(domain=domain, workflowId=wid, runId=rid),
            "UnknownResourceFault",
        )
    )
    for n in range(_SIGNALS):
        swf.signal_workflow_execution(
            domain=domain, workflowId=wid, runId=rid, signalName=f"tick-{n}", input=str(n)
        )

    first = swf.poll_for_decision_task(domain=domain, taskList=queue, maximumPageSize=_PAGE)
    token = first.get("taskToken")
    assert token, f"the poll returned no decision task: {first!r}"
    pages = [first]
    while "nextPageToken" in pages[-1]:
        assert len(pages) < _MAX_PAGES, f"history still paging after {len(pages)} pages"
        pages.append(
            swf.poll_for_decision_task(
                domain=domain, taskList=queue, maximumPageSize=_PAGE,
                nextPageToken=pages[-1]["nextPageToken"],
            )
        )

    sizes = [len(p["events"]) for p in pages]
    assert all(0 < s <= _PAGE for s in sizes), f"page sizes {sizes!r} break the cap of {_PAGE}"
    owners = {(p["workflowExecution"]["workflowId"], p["workflowExecution"]["runId"]) for p in pages}
    assert owners == {(wid, rid)}, f"pages belong to {len(owners)} executions, expected only one"
    paged_ids = [e["eventId"] for p in pages for e in p["events"]]
    total = _SIGNALS + 3  # started, decision scheduled, the signals, decision started
    assert paged_ids == list(range(1, total + 1)), (
        f"paged event ids were {paged_ids!r}, expected 1..{total} each once in order"
    )
    assert len(pages) >= -(-total // _PAGE), (
        f"{total} events at {_PAGE} per page came back in only {len(pages)} pages"
    )

    full = swf.get_workflow_execution_history(domain=domain, execution=execution)["events"]
    paged_kinds = [e["eventType"] for p in pages for e in p["events"]]
    assert paged_kinds == [e["eventType"] for e in full[:total]], (
        f"paged event types {paged_kinds!r} differ from the execution history's"
    )

    # The first page's task token is still the live decision task after paging.
    swf.respond_decision_task_completed(
        taskToken=token,
        decisions=[
            {
                "decisionType": "CompleteWorkflowExecution",
                "completeWorkflowExecutionDecisionAttributes": {"result": str(len(paged_ids))},
            }
        ],
    )
    info = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "COMPLETED"), (
        f"completing the paged task left the execution "
        f"{info['executionStatus']!r}/{info.get('closeStatus')!r}, expected CLOSED/COMPLETED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
