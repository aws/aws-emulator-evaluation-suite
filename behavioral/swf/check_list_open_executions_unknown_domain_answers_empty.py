"""list-open-executions-unknown-domain-answers-empty."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-open-executions-unknown-domain-answers-empty"
GROUP = "visibility"
SERVICES = ["swf"]

# SWF cannot delete a domain, so every run reuses one registered on first use.
_DOMAIN = "sim2real-swf-shared"
_VERSION = "v1"
# A fixed name no check ever registers, so the refusal message carries no run-specific value.
_MISSING_DOMAIN = "sim2real-swf-never-registered-domain"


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _open_ids(swf, domain: str, workflow_id: str) -> list:
    ids, token = [], None
    while True:
        kw = {"nextPageToken": token} if token else {}
        page = swf.list_open_workflow_executions(
            domain=domain, startTimeFilter={"oldestDate": 0},
            executionFilter={"workflowId": workflow_id}, **kw,
        )
        ids.extend(i["execution"]["workflowId"] for i in page["executionInfos"])
        token = page.get("nextPageToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListOpenWorkflowExecutions on a domain that was never registered answers an empty list rather
    than an error, while DescribeDomain refuses that name and the registered domain lists its run.
    """
    swf = ctx.client("swf")
    _ensure_domain(swf)

    wf_type = {"name": ctx.unique_name("sim2real-swf-lsttype-"), "version": _VERSION}
    swf.register_workflow_type(
        domain=_DOMAIN, name=wf_type["name"], version=_VERSION,
        defaultTaskStartToCloseTimeout="120", defaultExecutionStartToCloseTimeout="900",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _drop_workflow_type(swf, wf_type))
    workflow_id = ctx.unique_name("sim2real-swf-lst-")
    run_id = swf.start_workflow_execution(
        domain=_DOMAIN, workflowId=workflow_id, workflowType=wf_type,
        taskList={"name": ctx.unique_name("sim2real-swf-lst-tl-")},
    )["runId"]
    ctx.on_cleanup(lambda: _terminate(swf, workflow_id, run_id))

    # Positive control: the listing is eventually consistent, so poll until the run appears.
    deadline = time.monotonic() + min(90.0, ctx.time_left() / 3)
    while workflow_id not in _open_ids(swf, _DOMAIN, workflow_id):
        if time.monotonic() > deadline:
            raise AssertionError("the open execution never appeared in its registered domain")
        time.sleep(1)

    missing = _MISSING_DOMAIN
    answer = swf.list_open_workflow_executions(
        domain=missing, startTimeFilter={"oldestDate": 0},
        executionFilter={"workflowId": workflow_id},
    )
    assert answer["executionInfos"] == [], (
        f"an unregistered domain listed {len(answer['executionInfos'])} execution(s)"
    )
    assert "nextPageToken" not in answer, "an unregistered domain's listing offered a next page"

    # The domain really is unknown: the listing answered empty instead of refusing it.
    got = _refusal(lambda: swf.describe_domain(name=missing))
    assert got == ("UnknownResourceFault", f"Unknown domain: {missing}"), (
        f"describing the unregistered domain answered {got!r}"
    )

    # The same execution filter still lists the run in the registered domain.
    assert _open_ids(swf, _DOMAIN, workflow_id) == [workflow_id], (
        "the registered domain stopped listing exactly its one open execution"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
