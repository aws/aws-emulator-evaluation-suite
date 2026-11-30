"""get-workflow-execution-history-unissued-page-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-workflow-execution-history-unissued-page-token-rejected"
GROUP = "decision-history"
SERVICES = ["swf"]

_FORGED = "c2ltMnJlYWwtbm90LWlzc3VlZA=="
_REFUSAL = ("ValidationException", "Invalid token")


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


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _unregister(swf, domain: str, wf_type: dict) -> None:
    """Deprecate and delete the check's workflow type."""
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    swf.delete_workflow_type(domain=domain, workflowType=wf_type)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetWorkflowExecutionHistory continues only from a nextPageToken it issued: a forged token
    is refused with ValidationException, while its own token still returns the next event.
    """
    swf = ctx.client("swf")
    domain = ctx.unique_name("sim2real-swf-histtok-")
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain), "UnknownResourceFault"))

    wf_type = {"name": ctx.unique_name("sim2real-histtok-wf-"), "version": "2024"}
    swf.register_workflow_type(domain=domain, **wf_type)
    ctx.on_cleanup(_teardown(lambda: _unregister(swf, domain, wf_type), "UnknownResourceFault"))

    workflow_id = ctx.unique_name("sim2real-histtok-run-")
    run_id = swf.start_workflow_execution(
        domain=domain,
        workflowId=workflow_id,
        workflowType=wf_type,
        taskList={"name": ctx.unique_name("sim2real-histtok-tl-")},
        executionStartToCloseTimeout="600",
        taskStartToCloseTimeout="60",
        childPolicy="TERMINATE",
    )["runId"]
    execution = {"workflowId": workflow_id, "runId": run_id}
    ctx.on_cleanup(
        _teardown(
            lambda: swf.terminate_workflow_execution(
                domain=domain, workflowId=workflow_id, runId=run_id
            ),
            "UnknownResourceFault",
        )
    )
    swf.signal_workflow_execution(
        domain=domain, workflowId=workflow_id, runId=run_id, signalName="mark", input="m"
    )

    def page(token=None):
        kwargs = {"nextPageToken": token} if token is not None else {}
        return swf.get_workflow_execution_history(
            domain=domain, execution=execution, maximumPageSize=1, **kwargs
        )

    head = page()
    assert [e["eventId"] for e in head["events"]] == [1], (
        f"the first one-event page held {[e['eventId'] for e in head['events']]!r}, expected [1]"
    )
    issued = head.get("nextPageToken")
    assert issued, f"a one-event page of a three-event history carried no nextPageToken: {head!r}"

    got = _refusal(lambda: page(_FORGED))
    assert got == _REFUSAL, f"a forged page token gave {got!r}, expected {_REFUSAL!r}"

    after = page(issued)
    assert [e["eventId"] for e in after["events"]] == [2], (
        f"the issued token led to events {[e['eventId'] for e in after['events']]!r}, expected [2]"
    )
    info = swf.describe_workflow_execution(domain=domain, execution=execution)
    counts = info["openCounts"]
    assert info["executionInfo"]["executionStatus"] == "OPEN" and counts["openDecisionTasks"] == 1, (
        f"the refused read changed the execution: status "
        f"{info['executionInfo']['executionStatus']!r}, open decision tasks {counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
