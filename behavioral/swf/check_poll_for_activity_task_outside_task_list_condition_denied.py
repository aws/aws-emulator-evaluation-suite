"""poll-for-activity-task-outside-task-list-condition-denied."""
from __future__ import annotations

import json
import re
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "poll-for-activity-task-outside-task-list-condition-denied"
GROUP = "activity-workers"
SERVICES = ["swf"]

# SWF offers no DeleteDomain, so every run shares one domain instead of leaving one behind.
_DOMAIN = "sim2real-swf-shared"
# A run id is an opaque base64 string of at most 64 characters.
_RUN_ID = re.compile(r"[0-9A-Za-z+/=]{1,64}")
_SESSION = "swf-worker"


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker whose policy limits PollForActivityTask by swf:taskList.name is refused with IAM's
    AccessDeniedException on any other task list and gets nothing there; its permitted list hands it work.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_PollForActivityTask.html
    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dev-iam.html
    """
    swf = ctx.client("swf")
    iam = ctx.client("iam")
    domain = _ensure_domain(swf)
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    granted_list = ctx.unique_name("sim2real-swf-ok-")
    withheld_list = ctx.unique_name("sim2real-swf-no-")
    decider_list = ctx.unique_name("sim2real-swf-dl-")
    domain_arn = f"arn:{partition}:swf:{ctx.region}:{ctx.account}:/domain/{domain}"

    role = ctx.unique_name("sim2real-swf-worker-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "swf:PollForActivityTask", "Resource": domain_arn,
        "Condition": {"StringEquals": {"swf:taskList.name": granted_list}},
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="poll-one-list", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName="poll-one-list"),
                            "NoSuchEntity"))
    worker = ctx.client("swf", creds=_assume(ctx, role_arn))

    act_type = {"name": ctx.unique_name("sim2real-swf-at-"), "version": "v1"}
    swf.register_activity_type(
        domain=domain, name=act_type["name"], version=act_type["version"],
        defaultTaskStartToCloseTimeout="300", defaultTaskScheduleToStartTimeout="300",
        defaultTaskScheduleToCloseTimeout="600", defaultTaskHeartbeatTimeout="NONE",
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
    swf.respond_decision_task_completed(taskToken=opening["taskToken"], decisions=[
        _schedule(act_type, "label-crate", granted_list),
        _schedule(act_type, "seal-crate", withheld_list),
    ])
    _events_until(swf, domain, execution, "ActivityTaskScheduled")

    # Positive control first, so a role that is not yet effective cannot pass for the denial.
    granted = _poll_as_worker(worker, domain, granted_list)
    assert granted["activityId"] == "label-crate", (
        f"the permitted task list handed out {granted['activityId']!r}, expected 'label-crate'"
    )
    assert isinstance(granted["taskToken"], str) and granted["taskToken"], (
        f"the permitted task carried a taskToken of type {type(granted['taskToken']).__name__}, "
        "expected a non-empty string"
    )

    code, message = _refusal(
        lambda: worker.poll_for_activity_task(domain=domain, taskList={"name": withheld_list}))
    assert code == "AccessDeniedException", (
        f"poll outside the permitted task list was refused with {code!r}, expected AccessDeniedException"
    )
    # The caller and resource ARNs between the two ends are run-specific and left ungraded.
    assert message.startswith("User: ") and message.endswith("swf:PollForActivityTask action"), (
        f"the denial message does not name the swf:PollForActivityTask action: {message!r}"
    )
    started = [e["activityTaskStartedEventAttributes"]["scheduledEventId"]
               for e in _events_until(swf, domain, execution, "ActivityTaskStarted")
               if e["eventType"] == "ActivityTaskStarted"]
    assert started == [_scheduled_id(swf, domain, execution, "label-crate")], (
        f"started activities were scheduled as events {started!r}; only the permitted one should be"
    )

    # The withheld task is still queued for a caller the policy does not restrict.
    sealed = swf.poll_for_activity_task(domain=domain, taskList={"name": withheld_list})
    assert sealed.get("activityId") == "seal-crate", (
        f"the unrestricted poll of the other task list got {sealed.get('activityId')!r}, expected 'seal-crate'"
    )
    swf.respond_activity_task_completed(taskToken=granted["taskToken"], result="labelled")
    swf.respond_activity_task_completed(taskToken=sealed["taskToken"], result="sealed")
    done = [e["activityTaskCompletedEventAttributes"].get("result")
            for e in _events_until(swf, domain, execution, "ActivityTaskCompleted", 2)
            if e["eventType"] == "ActivityTaskCompleted"]
    assert sorted(done) == ["labelled", "sealed"], f"completed results were {done!r}"


def _schedule(act_type: dict, activity_id: str, task_list: str) -> dict[str, Any]:
    return {"decisionType": "ScheduleActivityTask", "scheduleActivityTaskDecisionAttributes": {
        "activityType": act_type, "activityId": activity_id, "taskList": {"name": task_list},
    }}


def _scheduled_id(swf, domain: str, execution: dict, activity_id: str) -> int:
    events = _events_until(swf, domain, execution, "ActivityTaskScheduled")
    ids = [e["eventId"] for e in events if e["eventType"] == "ActivityTaskScheduled"
           and e["activityTaskScheduledEventAttributes"]["activityId"] == activity_id]
    assert len(ids) == 1, f"expected one schedule of {activity_id!r}, saw {len(ids)}"
    return ids[0]


def _assume(ctx, role_arn: str) -> dict[str, str]:
    """Credentials for ``role_arn``, retried while its new trust policy propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION,
                                DurationSeconds=900)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))  # IAM propagation exposes no condition to poll
    raise AssertionError("unreachable")


def _poll_as_worker(worker, domain: str, task_list: str) -> dict[str, Any]:
    """The worker's first task on ``task_list``, retried while its inline policy propagates."""
    for attempt in range(10):
        try:
            task = worker.poll_for_activity_task(domain=domain, taskList={"name": task_list})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))  # IAM propagation exposes no condition to poll
            continue
        if task.get("taskToken"):
            return task
    raise AssertionError(f"the worker received no task on the permitted task list {task_list!r}")


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a success raises naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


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


def _events_until(swf, domain: str, execution: dict, event_type: str,
                  count: int = 1) -> list[dict[str, Any]]:
    """The full history once it holds ``count`` ``event_type`` events."""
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
        if sum(e["eventType"] == event_type for e in events) >= count:
            return events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {event_type} within 60 s; history was {[e['eventType'] for e in events]!r}"
            )
        time.sleep(1)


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
