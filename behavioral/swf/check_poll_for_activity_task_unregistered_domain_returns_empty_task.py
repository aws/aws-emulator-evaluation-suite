"""poll-for-activity-task-unregistered-domain-returns-empty-task."""
from __future__ import annotations

import re
import time
from typing import Any

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "poll-for-activity-task-unregistered-domain-returns-empty-task"
GROUP = "activity-workers"
SERVICES = ["swf"]

# SWF offers no DeleteDomain, so every run shares one domain instead of leaving one behind.
_DOMAIN = "sim2real-swf-shared"
# A run id is an opaque base64 string of at most 64 characters.
_RUN_ID = re.compile(r"[0-9A-Za-z+/=]{1,64}")


# timing:real-time — lease: 60 s https://docs.aws.amazon.com/amazonswf/latest/apireference/API_PollForActivityTask.html
@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """PollForActivityTask on a domain never registered is not refused: it answers an empty task,
    handing out nothing queued on that task list name elsewhere; the registered domain's poll gets it.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_PollForActivityTask.html
    """
    swf = ctx.client("swf")
    domain = _ensure_domain(swf)
    decider_list = ctx.unique_name("sim2real-swf-dl-")
    worker_list = ctx.unique_name("sim2real-swf-al-")
    act_type = {"name": ctx.unique_name("sim2real-swf-at-"), "version": "v1"}
    swf.register_activity_type(
        domain=domain, name=act_type["name"], version=act_type["version"],
        defaultTaskList={"name": worker_list}, defaultTaskStartToCloseTimeout="300",
        defaultTaskScheduleToStartTimeout="300", defaultTaskScheduleToCloseTimeout="600",
        defaultTaskHeartbeatTimeout="NONE",
    )
    ctx.on_cleanup(lambda: _retire_type(swf, domain, "activity", act_type))
    wf_type = {"name": ctx.unique_name("sim2real-swf-wt-"), "version": "v1"}
    swf.register_workflow_type(
        domain=domain, name=wf_type["name"], version=wf_type["version"],
        defaultTaskList={"name": decider_list}, defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="900", defaultChildPolicy="ABANDON",
    )
    ctx.on_cleanup(lambda: _retire_type(swf, domain, "workflow", wf_type))

    wf_id = ctx.unique_name("sim2real-swf-run-")
    run_id = swf.start_workflow_execution(domain=domain, workflowId=wf_id, workflowType=wf_type,
                                          tagList=["sim2real"])["runId"]
    execution = {"workflowId": wf_id, "runId": run_id}
    ctx.on_cleanup(_gone_ok(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=wf_id, runId=run_id),
        "UnknownResourceFault",
    ))
    assert isinstance(run_id, str) and _RUN_ID.fullmatch(run_id), (
        f"StartWorkflowExecution answered a runId of type {type(run_id).__name__} "
        f"and length {len(str(run_id))}, expected 1-64 base64 characters"
    )
    opening = _take_decision(swf, domain, decider_list)
    swf.respond_decision_task_completed(taskToken=opening["taskToken"], decisions=[{
        "decisionType": "ScheduleActivityTask",
        "scheduleActivityTaskDecisionAttributes": {
            "activityType": act_type, "activityId": "weigh-parcel", "input": "parcel-8",
        },
    }])
    _events_until(swf, domain, execution, "ActivityTaskScheduled")

    missing = ctx.unique_name("sim2real-swf-nodomain-")
    # The service may hold an idle poll for 60 s; the client waits longer and never resends it.
    poller = ctx.client("swf", config=Config(read_timeout=75, retries={"total_max_attempts": 1}))
    idle = poller.poll_for_activity_task(domain=missing, taskList={"name": worker_list})
    assert not idle.get("taskToken"), "a poll on an unregistered domain was handed a task token"
    assert (idle.get("activityId"), idle.get("startedEventId")) == (None, 0), (
        f"the unregistered domain's poll returned activity {idle.get('activityId')!r} "
        f"startedEventId {idle.get('startedEventId')!r}, expected an empty task"
    )
    kinds = [e["eventType"] for e in _events_until(swf, domain, execution, "ActivityTaskScheduled")]
    assert "ActivityTaskStarted" not in kinds, (
        f"the poll on another domain started the activity; history {kinds!r}"
    )

    task = swf.poll_for_activity_task(domain=domain, taskList={"name": worker_list}, identity="scale-1")
    assert task.get("taskToken"), "the registered domain's poll returned no task for the queued activity"
    assert (task["activityId"], task.get("input"), task["workflowExecution"]) == (
        "weigh-parcel", "parcel-8", execution), (
        f"the poll returned activity {task['activityId']!r} input {task.get('input')!r}"
    )
    swf.respond_activity_task_completed(taskToken=task["taskToken"], result="2.4kg")
    by_type = _index(_events_until(swf, domain, execution, "ActivityTaskCompleted"))
    started = by_type["ActivityTaskStarted"]
    assert [s["activityTaskStartedEventAttributes"].get("identity") for s in started] == ["scale-1"], (
        f"ActivityTaskStarted identities were {[s['activityTaskStartedEventAttributes'] for s in started]!r}"
    )
    assert task["startedEventId"] == started[0]["eventId"], (
        f"poll reported startedEventId {task['startedEventId']!r}, history has {started[0]['eventId']!r}"
    )
    result = by_type["ActivityTaskCompleted"][0]["activityTaskCompletedEventAttributes"].get("result")
    assert result == "2.4kg", f"ActivityTaskCompleted result was {result!r}"


def _ensure_domain(swf) -> str:
    """Register the shared domain when it is absent, or restore it when deprecated."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = "ABSENT"
    try:
        if status == "ABSENT":
            swf.register_domain(name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1",
                                tags=[{"key": "sim2real", "value": "swf-shared"}])
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":  # another run got there first
            raise
    return _DOMAIN


def _take_decision(swf, domain: str, task_list: str) -> dict[str, Any]:
    """Poll ``task_list`` until a decision task arrives."""
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        task = swf.poll_for_decision_task(domain=domain, taskList={"name": task_list})
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no decision task reached task list {task_list!r} within 150 s")


def _events_until(swf, domain: str, execution: dict, event_type: str) -> list[dict[str, Any]]:
    """The full history once it holds an ``event_type`` event."""
    deadline = time.monotonic() + 60
    while True:
        events: list[dict[str, Any]] = []
        kw: dict[str, Any] = {"domain": domain, "execution": execution}
        while True:
            page = swf.get_workflow_execution_history(**kw)
            events += page["events"]
            if not page.get("nextPageToken"):
                break
            kw["nextPageToken"] = page["nextPageToken"]
        if any(e["eventType"] == event_type for e in events):
            return events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {event_type} within 60 s; history was {[e['eventType'] for e in events]!r}"
            )
        time.sleep(1)


def _index(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for e in events:
        out.setdefault(e["eventType"], []).append(e)
    return out


def _gone_ok(undo, *gone: str):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _retire_type(swf, domain: str, kind: str, ref: dict) -> None:
    """Deprecate then delete one of the check's activity or workflow types."""
    key = f"{kind}Type"
    _gone_ok(lambda: getattr(swf, f"deprecate_{kind}_type")(domain=domain, **{key: ref}),
             "UnknownResourceFault", "TypeDeprecatedFault")()
    _gone_ok(lambda: getattr(swf, f"delete_{kind}_type")(domain=domain, **{key: ref}),
             "UnknownResourceFault")()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
