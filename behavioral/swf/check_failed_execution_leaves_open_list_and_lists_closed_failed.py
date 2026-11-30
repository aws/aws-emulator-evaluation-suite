"""failed-execution-leaves-open-list-and-lists-closed-failed."""
from __future__ import annotations

import datetime
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failed-execution-leaves-open-list-and-lists-closed-failed"
GROUP = "visibility"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_VERSION = "v1"
_REASON = "order rejected by decider"


def _use_domain(swf) -> str:
    """Make the reusable domain usable: register it if absent, undeprecate it if deprecated."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = ""
    try:
        if not status:
            swf.register_domain(
                name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _ignoring(codes, call):
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _infos(lister, **req) -> list:
    """Every executionInfo a visibility list returns, following page tokens."""
    out, token = [], None
    while True:
        page = lister(**req, **({"nextPageToken": token} if token else {}))
        out.extend(page["executionInfos"])
        token = page.get("nextPageToken")
        if not token:
            return out


def _settle(read, want, what):
    """Poll ``read()`` until it equals ``want``; raises with the last answer when it never does."""
    deadline = time.monotonic() + 90
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An execution its decider fails drops out of ListOpenWorkflowExecutions and is listed closed with
    closeStatus FAILED, only under the FAILED close-status filter; a sibling left running stays open.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_ListClosedWorkflowExecutions.html
    """
    swf = ctx.client("swf", config=Config(read_timeout=75, retries={"max_attempts": 2}))
    domain = _use_domain(swf)
    wf_type = {"name": ctx.unique_name("sim2real-failvis-"), "version": _VERSION}
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultChildPolicy="TERMINATE",
        defaultTaskStartToCloseTimeout="60",
        defaultExecutionStartToCloseTimeout="600",
    )

    def _retire() -> None:
        _ignoring(("TypeDeprecatedFault", "UnknownResourceFault"),
                  lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type))()
        _ignoring(("UnknownResourceFault",), lambda: swf.delete_workflow_type(domain=domain, workflowType=wf_type))()

    ctx.on_cleanup(_retire)

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    runs = {}
    for role in ("failing", "running"):
        workflow_id = ctx.unique_name(f"sim2real-failvis-{role}-")
        task_list = ctx.unique_name(f"sim2real-failvis-{role}-tl-")
        run_id = swf.start_workflow_execution(
            domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList={"name": task_list}
        )["runId"]
        ctx.on_cleanup(_ignoring(("UnknownResourceFault",), lambda w=workflow_id, r=run_id:
                                 swf.terminate_workflow_execution(domain=domain, workflowId=w, runId=r)))
        runs[role] = (workflow_id, run_id, task_list)

    fail_id, fail_run, fail_tl = runs["failing"]
    keep_id, keep_run, _ = runs["running"]
    task = swf.poll_for_decision_task(domain=domain, taskList={"name": fail_tl})
    assert task.get("taskToken"), f"no decision task arrived for the execution to fail: {task!r}"
    assert task["workflowExecution"] == {"workflowId": fail_id, "runId": fail_run}, task["workflowExecution"]
    swf.respond_decision_task_completed(
        taskToken=task["taskToken"],
        decisions=[{
            "decisionType": "FailWorkflowExecution",
            "failWorkflowExecutionDecisionAttributes": {"reason": _REASON, "details": "{}"},
        }],
    )

    def closed(status):
        # closeStatusFilter excludes executionFilter, so the run is picked out of the status listing
        return [(i["execution"]["runId"], i.get("closeStatus"), i["executionStatus"])
                for i in _infos(swf.list_closed_workflow_executions, domain=domain,
                                startTimeFilter={"oldestDate": since},
                                closeStatusFilter={"status": status})
                if i["execution"]["workflowId"] == fail_id]

    def still_open(workflow_id):
        return [(i["execution"]["runId"], i.get("closeStatus"), i["executionStatus"])
                for i in _infos(swf.list_open_workflow_executions, domain=domain,
                                startTimeFilter={"oldestDate": since},
                                executionFilter={"workflowId": workflow_id})]

    _settle(lambda: closed("FAILED"), [(fail_run, "FAILED", "CLOSED")], "closed FAILED listing")
    _settle(lambda: still_open(fail_id), [], "open listing of the failed execution")
    for other in ("COMPLETED", "CANCELED", "TERMINATED", "CONTINUED_AS_NEW", "TIMED_OUT"):
        listed = closed(other)
        assert listed == [], f"failed run listed under close status {other}: {listed!r}"
    count = swf.count_closed_workflow_executions(
        domain=domain, startTimeFilter={"oldestDate": since},
        executionFilter={"workflowId": fail_id},
    )
    assert (count["count"], count["truncated"]) == (1, False), f"closed count for the workflow id was {count!r}"

    # the sibling never got a decision, so it is still open and carries no close status
    _settle(lambda: still_open(keep_id), [(keep_run, None, "OPEN")], "open listing of the running sibling")

    history = swf.get_workflow_execution_history(
        domain=domain, execution={"workflowId": fail_id, "runId": fail_run}, reverseOrder=True, maximumPageSize=1
    )["events"]
    assert history[0]["eventType"] == "WorkflowExecutionFailed", f"last event was {history[0]['eventType']!r}"
    assert history[0]["workflowExecutionFailedEventAttributes"]["reason"] == _REASON, history[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
