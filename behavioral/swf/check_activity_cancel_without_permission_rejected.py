"""activity-cancel-without-permission-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-cancel-without-permission-rejected"
GROUP = "access-control"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_ACTION = "swf:RespondActivityTaskCanceled"
_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")


def _domain(swf) -> str:
    """The account's long-lived workflow domain; SWF offers no way to delete a domain."""
    try:
        info = swf.describe_domain(name=_DOMAIN)["domainInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        info = None
    try:
        if info is None:
            swf.register_domain(
                name=_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real:infra", "value": "swf-shared"}],
            )
        elif info["status"] == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # Another caller registered or restored it between the read and the write.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _retire(swf, domain: str, kind: str, ref: dict) -> None:
    """Deprecate, then delete, a workflow or activity type."""
    key = f"{kind}Type"
    try:
        getattr(swf, f"deprecate_{kind}_type")(domain=domain, **{key: ref})
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    try:
        getattr(swf, f"delete_{kind}_type")(domain=domain, **{key: ref})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _terminate(swf, domain: str, workflow_id: str) -> None:
    try:
        swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _assume(sts, role_arn: str, session: str) -> dict:
    """Temporary keys for ``role_arn``, retrying while a new role's trust propagates."""
    for attempt in range(10):
        try:
            keys = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {
                "aws_access_key_id": keys["AccessKeyId"],
                "aws_secret_access_key": keys["SecretAccessKey"],
                "aws_session_token": keys["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _task(ctx, poll, **kw) -> dict:
    """The next task ``poll`` hands out; each long poll returns empty after 60 s."""
    while ctx.time_left() > 70:
        task = poll(**kw)
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no task arrived for {kw!r}")


def _events(swf, domain: str, execution: dict) -> list[dict]:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution=execution
    )
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker whose policy grants heartbeats but not RespondActivityTaskCanceled is refused with
    AccessDeniedException, and the activity stays open until a permitted worker cancels it.
    """
    swf = ctx.client("swf")
    iam = ctx.client("iam")
    domain = _domain(swf)
    domain_arn = f"arn:aws:swf:{ctx.region}:{ctx.account}:/domain/{domain}"

    role = ctx.unique_name("sim2real-swfcx-")
    policy = "heartbeat-only"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "swf:RecordActivityTaskHeartbeat",
                "Resource": domain_arn,
            }],
        }),
    )

    tasks = ctx.unique_name("sim2real-swfcx-tl-")
    wf_type = {"name": ctx.unique_name("sim2real-swfcx-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=domain, name=wf_type["name"], version=wf_type["version"],
        defaultTaskList={"name": tasks}, defaultTaskStartToCloseTimeout="30",
        defaultExecutionStartToCloseTimeout="600", defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _retire(swf, domain, "workflow", wf_type))
    act_type = {"name": ctx.unique_name("sim2real-swfcx-act-"), "version": "1"}
    swf.register_activity_type(
        domain=domain, name=act_type["name"], version=act_type["version"],
        defaultTaskList={"name": tasks}, defaultTaskScheduleToStartTimeout="120",
        defaultTaskStartToCloseTimeout="400", defaultTaskScheduleToCloseTimeout="500",
        defaultTaskHeartbeatTimeout="NONE",
    )
    ctx.on_cleanup(lambda: _retire(swf, domain, "activity", act_type))

    workflow_id = ctx.unique_name("sim2real-swfcx-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type
    )["runId"]
    ctx.on_cleanup(lambda: _terminate(swf, domain, workflow_id))
    execution = {"workflowId": workflow_id, "runId": run_id}

    activity_id = "pack-order"
    decision = _task(ctx, swf.poll_for_decision_task, domain=domain, taskList={"name": tasks})
    swf.respond_decision_task_completed(taskToken=decision["taskToken"], decisions=[{
        "decisionType": "ScheduleActivityTask",
        "scheduleActivityTaskDecisionAttributes": {"activityType": act_type, "activityId": activity_id},
    }])
    work = _task(ctx, swf.poll_for_activity_task, domain=domain, taskList={"name": tasks})
    token = work["taskToken"]

    # The decider asks for the running activity to be cancelled.
    swf.signal_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id, signalName="abort")
    decision = _task(ctx, swf.poll_for_decision_task, domain=domain, taskList={"name": tasks})
    swf.respond_decision_task_completed(taskToken=decision["taskToken"], decisions=[{
        "decisionType": "RequestCancelActivityTask",
        "requestCancelActivityTaskDecisionAttributes": {"activityId": activity_id},
    }])

    session = "swf-worker"
    worker = ctx.client("swf", creds=_assume(ctx.client("sts"), role_arn, session))

    # Positive control: the role's granted action works on this token once its new keys and
    # policy have propagated.
    for attempt in range(10):
        try:
            beat = worker.record_activity_task_heartbeat(taskToken=token)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert beat["cancelRequested"] is True, f"the heartbeat reports cancelRequested={beat['cancelRequested']!r}"

    code, message = _refusal(lambda: worker.respond_activity_task_canceled(taskToken=token, details="by role"))
    # The caller and resource ARNs between these fragments vary with the run and the account.
    assert code == "AccessDeniedException", f"the unpermitted cancel answered code {code!r}"
    assert message.startswith("User: arn:aws:sts::") and message.endswith(
        f" because no identity-based policy allows the {_ACTION} action"
    ), f"the unpermitted cancel answered message {message!r}"
    assert f" is not authorized to perform: {_ACTION} on resource: " in message, (
        f"the refusal does not name {_ACTION}: {message!r}"
    )

    history = _events(swf, domain, execution)
    assert not [e for e in history if e["eventType"] == "ActivityTaskCanceled"], (
        "the refused cancel still recorded an ActivityTaskCanceled event"
    )
    open_tasks = swf.describe_workflow_execution(domain=domain, execution=execution)["openCounts"]
    assert open_tasks["openActivityTasks"] == 1, (
        f"after the refused cancel {open_tasks['openActivityTasks']!r} activity tasks are open, expected 1"
    )

    # The same token cancels the activity for a caller allowed to.
    swf.respond_activity_task_canceled(taskToken=token, details="by permitted worker")
    history = _events(swf, domain, execution)
    canceled = [e for e in history if e["eventType"] == "ActivityTaskCanceled"]
    assert len(canceled) == 1, f"the history holds {len(canceled)} ActivityTaskCanceled events, expected 1"
    assert canceled[0]["activityTaskCanceledEventAttributes"].get("details") == "by permitted worker", (
        f"the cancellation carries {canceled[0]['activityTaskCanceledEventAttributes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
