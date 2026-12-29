"""per-execution-decision-task-lists-route-each-execution-to-its-own-list."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "per-execution-decision-task-lists-route-each-execution-to-its-own-list"
GROUP = "task-routing"
SERVICES = ["swf"]

# Domains cannot be deleted, so runs share one and restore it when it reads deprecated.
_DOMAIN = "sim2real-swf-shared"
# The documented upper bound on a task token's length.
_TOKEN_MAX = 1024


def _adopt_domain(swf) -> None:
    """Make the shared domain REGISTERED: register it if missing, undeprecate it if retired."""
    try:
        state = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        state = None
    try:
        if state is None:
            swf.register_domain(name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1")
        elif state == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # A concurrent run got there first.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise


def _drop_workflow_type(swf, ref: dict) -> None:
    """Deprecate the workflow type, then delete it; either step may already be done."""
    try:
        swf.deprecate_workflow_type(domain=_DOMAIN, workflowType=ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    try:
        swf.delete_workflow_type(domain=_DOMAIN, workflowType=ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _end_run(swf, wid: str, rid: str) -> None:
    """Terminate a run still open; a closed run answers UnknownResourceFault."""
    try:
        swf.terminate_workflow_execution(domain=_DOMAIN, workflowId=wid, runId=rid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _token(task: dict, what: str) -> str:
    """Return the task's token after checking it is a 1-1024 character string."""
    token = task.get("taskToken")
    assert isinstance(token, str) and 1 <= len(token) <= _TOKEN_MAX, (
        f"{what} answered a taskToken of type {type(token).__name__} and length "
        f"{len(token) if isinstance(token, str) else None}, expected a 1-{_TOKEN_MAX} char string"
    )
    return token


def _take_decision(ctx, poller, task_list: str) -> dict:
    """Long-poll one decision task list until it hands out a task, within the time left."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(200.0, left - 90.0))
    while time.monotonic() < deadline:
        task = poller.poll_for_decision_task(domain=_DOMAIN, taskList={"name": task_list})
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no decision task came off list {task_list!r} before the deadline")


# timing:real-time — lease: 60 s https://docs.aws.amazon.com/amazonswf/latest/apireference/API_PollForDecisionTask.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """Two runs of one workflow type started on their own decision task lists are each handed out
    only from their own list, and the type's default list stays empty, so one decider can serve
    each run by polling that run's list.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dev-task-lists.html
    """
    swf = ctx.client("swf")
    _adopt_domain(swf)
    # An idle decision poll is held up to 60 s; the client waits past that and sends it once.
    poller = ctx.client("swf", config=Config(read_timeout=75, retries={"total_max_attempts": 1}))

    default_list = ctx.unique_name("sim2real-swf-default-")
    wf = {"name": ctx.unique_name("sim2real-swf-route-"), "version": "1"}
    swf.register_workflow_type(
        domain=_DOMAIN, name=wf["name"], version=wf["version"],
        defaultTaskList={"name": default_list}, defaultChildPolicy="TERMINATE",
        defaultTaskStartToCloseTimeout="120", defaultExecutionStartToCloseTimeout="900",
    )
    ctx.on_cleanup(lambda ref=dict(wf): _drop_workflow_type(swf, ref))

    runs = {}
    for label in ("north", "south"):
        own_list = ctx.unique_name(f"sim2real-swf-{label}-")
        wid = ctx.unique_name(f"sim2real-swf-{label}-run-")
        rid = swf.start_workflow_execution(
            domain=_DOMAIN, workflowId=wid, workflowType=wf, taskList={"name": own_list},
            input=label,
        )["runId"]
        ctx.on_cleanup(lambda w=wid, r=rid: _end_run(swf, w, r))
        assert isinstance(rid, str) and 1 <= len(rid) <= 64, f"runId {rid!r} is not 1-64 chars"
        runs[label] = {"list": own_list, "execution": {"workflowId": wid, "runId": rid}}

    # The run started last is drained first: each list carries only its own run's task.
    for label in ("south", "north"):
        mine = runs[label]
        task = _take_decision(ctx, poller, mine["list"])
        got = task["workflowExecution"]
        assert got == mine["execution"], (
            f"list {label!r} handed out a task for {got!r}, expected {mine['execution']!r}"
        )
        assert task["workflowType"] == wf, (
            f"the {label!r} task names type {task['workflowType']!r}, expected {wf!r}"
        )
        started = task["events"][0]
        attrs = started.get("workflowExecutionStartedEventAttributes", {})
        assert (started["eventType"], attrs.get("taskList"), attrs.get("input")) == (
            "WorkflowExecutionStarted", {"name": mine["list"]}, label
        ), (
            f"the {label!r} task's first event is {started['eventType']!r} with task list "
            f"{attrs.get('taskList')!r} and input {attrs.get('input')!r}"
        )
        mine["token"] = _token(task, f"the {label!r} list")

    idle = poller.poll_for_decision_task(domain=_DOMAIN, taskList={"name": default_list})
    assert not idle.get("taskToken"), (
        f"the type's default list handed out a task for {idle.get('workflowExecution')!r}; "
        "both runs were started on lists of their own"
    )
    assert idle.get("startedEventId") == 0, (
        f"the idle poll of the default list answered startedEventId {idle.get('startedEventId')!r}"
    )

    for label, mine in runs.items():
        swf.respond_decision_task_completed(taskToken=mine["token"], decisions=[{
            "decisionType": "CompleteWorkflowExecution",
            "completeWorkflowExecutionDecisionAttributes": {"result": f"done-{label}"},
        }])
    for label, mine in runs.items():
        desc = swf.describe_workflow_execution(domain=_DOMAIN, execution=mine["execution"])
        info, conf = desc["executionInfo"], desc["executionConfiguration"]
        assert (info["executionStatus"], info.get("closeStatus"), conf["taskList"]) == (
            "CLOSED", "COMPLETED", {"name": mine["list"]}
        ), (
            f"run {label!r} reads {info['executionStatus']!r}/{info.get('closeStatus')!r} "
            f"on task list {conf['taskList']!r}, expected CLOSED/COMPLETED on its own list"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
