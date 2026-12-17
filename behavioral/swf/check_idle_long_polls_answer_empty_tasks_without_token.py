"""idle-long-polls-answer-empty-tasks-without-token."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "idle-long-polls-answer-empty-tasks-without-token"
GROUP = "task-polling"
SERVICES = ["swf"]

# SWF has no DeleteDomain: every run adopts this one domain, registering it only when absent.
_DOMAIN = "swf-behavior-shared"
_RUN_ID = re.compile(r"^[0-9A-Za-z+/=]{1,64}$")
_TOKEN = re.compile(r"^\S{1,1024}$")
# An idle poll is held for the documented 60 s; graded as a lower bound with 10 s of slack.
_MIN_HOLD_S = 50.0


def _domain(swf) -> str:
    """Register the reused domain when it is missing and restore it when deprecated."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = "ABSENT"
    try:
        if status == "ABSENT":
            swf.register_domain(name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1")
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # Another run registered or restored the domain between the read and the write.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _retire(swf, kind: str, type_ref: dict) -> None:
    """Deprecate, then delete, a workflow or activity type this check registered."""
    key = "workflowType" if kind == "workflow" else "activityType"
    deprecate = getattr(swf, f"deprecate_{kind}_type")
    delete = getattr(swf, f"delete_{kind}_type")
    try:
        deprecate(domain=_DOMAIN, **{key: type_ref})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    try:
        delete(domain=_DOMAIN, **{key: type_ref})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _terminate(swf, workflow_id: str, run_id: str) -> None:
    """Terminate the execution; one already closed reads as unknown."""
    try:
        swf.terminate_workflow_execution(domain=_DOMAIN, workflowId=workflow_id, runId=run_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _raw_bodies(client) -> dict:
    """Keep the undecoded JSON body of each poll answer, keyed by operation name."""
    seen: dict = {}

    def keep(http_response, model, **_kwargs) -> None:
        seen[model.name] = http_response.content

    client.meta.events.register("after-call.swf.PollForDecisionTask", keep)
    client.meta.events.register("after-call.swf.PollForActivityTask", keep)
    return seen


def _members(answer: dict) -> dict:
    return {k: v for k, v in answer.items() if k != "ResponseMetadata"}


def _poll_until_task(poll, ctx, what: str) -> dict:
    """Poll until a task is handed out on a list that has work queued."""
    deadline = time.monotonic() + max(20.0, min(150.0, (ctx.time_left() or 900.0) - 60))
    while time.monotonic() < deadline:
        task = poll()
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no {what} task was handed out once work was queued")


# timing:real-time — lease: 60 s https://docs.aws.amazon.com/amazonswf/latest/apireference/API_PollForDecisionTask.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A decision or activity poll on a task list with no work is held, then answers 200 with an
    empty task that carries no taskToken member; once work is queued the same polls hand it out.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_PollForActivityTask.html
    """
    swf = ctx.client("swf")
    _domain(swf)
    # The service holds an idle poll for 60 s; the client waits longer and never resends it.
    poller = ctx.client("swf", config=Config(read_timeout=75, retries={"total_max_attempts": 1}))
    raw = _raw_bodies(poller)
    decision_list = ctx.unique_name("swf-dtl-")
    activity_list = ctx.unique_name("swf-atl-")

    began = time.monotonic()
    idle_decision = poller.poll_for_decision_task(domain=_DOMAIN, taskList={"name": decision_list})
    held = time.monotonic() - began
    assert held >= _MIN_HOLD_S, f"the idle decision poll answered after {held:.1f} s, not held"
    status = idle_decision["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the idle decision poll answered HTTP {status}, expected 200"
    body = json.loads(raw["PollForDecisionTask"])
    assert body == {"previousStartedEventId": 0, "startedEventId": 0}, (
        f"the idle decision poll answered body {body!r}, expected only the two zero event ids"
    )
    assert _members(idle_decision) == {"previousStartedEventId": 0, "startedEventId": 0}, (
        f"the idle decision poll decoded to {_members(idle_decision)!r}"
    )

    began = time.monotonic()
    idle_activity = poller.poll_for_activity_task(domain=_DOMAIN, taskList={"name": activity_list})
    held = time.monotonic() - began
    assert held >= _MIN_HOLD_S, f"the idle activity poll answered after {held:.1f} s, not held"
    status = idle_activity["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the idle activity poll answered HTTP {status}, expected 200"
    body = json.loads(raw["PollForActivityTask"])
    assert body == {"startedEventId": 0}, (
        f"the idle activity poll answered body {body!r}, expected only startedEventId 0"
    )
    assert _members(idle_activity) == {"startedEventId": 0}, (
        f"the idle activity poll decoded to {_members(idle_activity)!r}"
    )

    wf_type = {"name": ctx.unique_name("swf-idle-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=_DOMAIN, name=wf_type["name"], version=wf_type["version"],
        defaultTaskList={"name": decision_list}, defaultChildPolicy="TERMINATE",
        defaultTaskStartToCloseTimeout="60", defaultExecutionStartToCloseTimeout="600",
    )
    ctx.on_cleanup(lambda: _retire(swf, "workflow", wf_type))
    act_type = {"name": ctx.unique_name("swf-idle-act-"), "version": "1"}
    swf.register_activity_type(
        domain=_DOMAIN, name=act_type["name"], version=act_type["version"],
        defaultTaskList={"name": activity_list}, defaultTaskStartToCloseTimeout="120",
        defaultTaskScheduleToStartTimeout="120", defaultTaskScheduleToCloseTimeout="240",
        defaultTaskHeartbeatTimeout="NONE",
    )
    ctx.on_cleanup(lambda: _retire(swf, "activity", act_type))

    wf_id = ctx.unique_name("swf-idle-run-")
    run_id = swf.start_workflow_execution(
        domain=_DOMAIN, workflowId=wf_id, workflowType=wf_type, tagList=["orders"]
    )["runId"]
    ctx.on_cleanup(lambda: _terminate(swf, wf_id, run_id))
    assert _RUN_ID.match(run_id), f"runId {run_id!r} is not 1-64 base64 characters"
    execution = {"workflowId": wf_id, "runId": run_id}

    decision = _poll_until_task(
        lambda: poller.poll_for_decision_task(domain=_DOMAIN, taskList={"name": decision_list}),
        ctx, "decision",
    )
    assert _TOKEN.match(decision["taskToken"]), "the decision task token is not 1-1024 characters"
    assert decision["workflowExecution"] == execution, (
        f"the decision task is for {decision['workflowExecution']!r}, expected the started run"
    )
    assert decision["startedEventId"] > 0 and decision["events"], (
        f"the decision task has startedEventId {decision['startedEventId']!r} "
        f"and {len(decision['events'])} events"
    )
    swf.respond_decision_task_completed(taskToken=decision["taskToken"], decisions=[{
        "decisionType": "ScheduleActivityTask",
        "scheduleActivityTaskDecisionAttributes": {
            "activityType": act_type, "activityId": "count-boxes", "input": "boxes-3",
        },
    }])

    activity = _poll_until_task(
        lambda: poller.poll_for_activity_task(domain=_DOMAIN, taskList={"name": activity_list}),
        ctx, "activity",
    )
    assert _TOKEN.match(activity["taskToken"]), "the activity task token is not 1-1024 characters"
    assert (activity["activityId"], activity["input"], activity["workflowExecution"]) == (
        "count-boxes", "boxes-3", execution
    ), (
        f"the activity task carries id {activity.get('activityId')!r} input "
        f"{activity.get('input')!r} for {activity.get('workflowExecution')!r}"
    )
    assert activity["startedEventId"] > 0, (
        f"the handed-out activity task has startedEventId {activity['startedEventId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
