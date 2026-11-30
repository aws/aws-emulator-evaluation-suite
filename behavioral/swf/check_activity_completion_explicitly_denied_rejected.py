"""activity-completion-explicitly-denied-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-completion-explicitly-denied-rejected"
GROUP = "access-control"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_DENIED = "swf:RespondActivityTaskCompleted"
# A role minted moments ago can answer these until its keys and policy reach every endpoint.
_NOT_YET = ("AccessDeniedException", "UnrecognizedClientException")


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


def _refused(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an accepted call raises AssertionError."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, yet it answered {accepted!r}")


def _remove_type(swf, domain: str, kind: str, ref: dict) -> None:
    """Deprecate, then delete, a workflow or activity type."""
    arg = {f"{kind}Type": ref}
    try:
        getattr(swf, f"deprecate_{kind}_type")(domain=domain, **arg)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    try:
        getattr(swf, f"delete_{kind}_type")(domain=domain, **arg)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _close(swf, domain: str, workflow_id: str) -> None:
    try:
        swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _remove_role(iam, role: str, policy: str) -> None:
    for undo, kw in ((iam.delete_role_policy, {"PolicyName": policy}), (iam.delete_role, {})):
        try:
            undo(RoleName=role, **kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _with_backoff(fn, retry_on: tuple[str, ...]):
    """``fn()``, retried at most ten times with backoff while it fails with one of ``retry_on``."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_on or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _next(ctx, poll, **kw) -> dict:
    """The next task ``poll`` returns; an empty long poll comes back after 60 s."""
    while ctx.time_left() > 70:
        task = poll(**kw)
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no task was handed out for {kw!r}")


def _completions(swf, domain: str, execution: dict) -> list[dict]:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution=execution
    )
    return [
        e["activityTaskCompletedEventAttributes"]
        for page in pages
        for e in page["events"]
        if e["eventType"] == "ActivityTaskCompleted"
    ]


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker allowed swf:* on the domain but explicitly denied RespondActivityTaskCompleted polls its
    task yet cannot complete it: AccessDeniedException, and no completion until a permitted caller's.
    """
    swf = ctx.client("swf")
    iam = ctx.client("iam")
    domain = _domain(swf)
    domain_arn = f"arn:aws:swf:{ctx.region}:{ctx.account}:/domain/{domain}"

    role = ctx.unique_name("sim2real-swfdeny-")
    policy = "all-but-complete"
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
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "swf:*", "Resource": domain_arn},
                {"Effect": "Deny", "Action": _DENIED, "Resource": domain_arn},
            ],
        }),
    )

    queue = ctx.unique_name("sim2real-swfdeny-tl-")
    flow = {"name": ctx.unique_name("sim2real-swfdeny-wf-"), "version": "2"}
    swf.register_workflow_type(
        domain=domain, name=flow["name"], version=flow["version"],
        defaultTaskList={"name": queue}, defaultTaskStartToCloseTimeout="30",
        defaultExecutionStartToCloseTimeout="600", defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _remove_type(swf, domain, "workflow", flow))
    step = {"name": ctx.unique_name("sim2real-swfdeny-act-"), "version": "2"}
    swf.register_activity_type(
        domain=domain, name=step["name"], version=step["version"],
        defaultTaskList={"name": queue}, defaultTaskScheduleToStartTimeout="300",
        defaultTaskStartToCloseTimeout="300", defaultTaskScheduleToCloseTimeout="500",
        defaultTaskHeartbeatTimeout="NONE",
    )
    ctx.on_cleanup(lambda: _remove_type(swf, domain, "activity", step))

    workflow_id = ctx.unique_name("sim2real-swfdeny-run-")
    run_id = swf.start_workflow_execution(domain=domain, workflowId=workflow_id, workflowType=flow)["runId"]
    ctx.on_cleanup(lambda: _close(swf, domain, workflow_id))
    execution = {"workflowId": workflow_id, "runId": run_id}

    decision = _next(ctx, swf.poll_for_decision_task, domain=domain, taskList={"name": queue})
    swf.respond_decision_task_completed(taskToken=decision["taskToken"], decisions=[{
        "decisionType": "ScheduleActivityTask",
        "scheduleActivityTaskDecisionAttributes": {
            "activityType": step, "activityId": "ship-parcel", "input": "parcel 42",
        },
    }])

    session = "denied-worker"
    keys = _with_backoff(
        lambda: ctx.client("sts").assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"],
        ("AccessDenied",),
    )
    worker = ctx.client("swf", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })

    # Positive control: the allow statement lets the role describe the domain and take the task.
    _with_backoff(lambda: worker.describe_domain(name=domain), _NOT_YET)
    task = _next(ctx, worker.poll_for_activity_task, domain=domain, taskList={"name": queue})
    assert (task["activityId"], task.get("input")) == ("ship-parcel", "parcel 42"), (
        f"the role was handed activity {task['activityId']!r} with input {task.get('input')!r}"
    )

    code, message = _refused(
        lambda: worker.respond_activity_task_completed(taskToken=task["taskToken"], result="shipped by role")
    )
    # The caller and resource ARNs between these fragments vary with the run and the account.
    assert code == "AccessDeniedException", f"the denied completion answered code {code!r}"
    assert message.startswith("User: arn:aws:sts::") and message.endswith(
        " with an explicit deny in an identity-based policy"
    ), f"the denied completion answered message {message!r}"
    assert f" is not authorized to perform: {_DENIED} on resource: " in message, (
        f"the refusal does not name {_DENIED}: {message!r}"
    )

    assert _completions(swf, domain, execution) == [], "the denied completion still reached the history"
    counts = swf.describe_workflow_execution(domain=domain, execution=execution)["openCounts"]
    assert counts["openActivityTasks"] == 1, (
        f"{counts['openActivityTasks']!r} activity tasks are open after the denied completion, expected 1"
    )

    # The same token completes the activity for a caller the deny does not cover.
    swf.respond_activity_task_completed(taskToken=task["taskToken"], result="shipped")
    done = _completions(swf, domain, execution)
    assert [c.get("result") for c in done] == ["shipped"], (
        f"the history holds completions {done!r}, expected one carrying 'shipped'"
    )
    counts = swf.describe_workflow_execution(domain=domain, execution=execution)["openCounts"]
    assert counts["openActivityTasks"] == 0, (
        f"{counts['openActivityTasks']!r} activity tasks remain open after the permitted completion"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
