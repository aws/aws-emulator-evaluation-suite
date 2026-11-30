"""respond-activity-failed-from-role-lacking-permission-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "respond-activity-failed-from-role-lacking-permission-rejected"
GROUP = "authorization"
SERVICES = ["swf", "iam", "sts"]

_DOMAIN = "sim2real-swf-shared"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _ensure_domain(swf) -> str:
    """The domain this check works in, registered when absent; SWF cannot delete a domain."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real", "value": "swf"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _retire(swf, domain: str, kind: str, ref: dict) -> None:
    """Deprecate, then delete, a workflow or activity type."""
    key = f"{kind}Type"
    try:
        getattr(swf, f"deprecate_{kind}_type")(domain=domain, **{key: ref})
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    _teardown(lambda: getattr(swf, f"delete_{kind}_type")(domain=domain, **{key: ref}),
              "UnknownResourceFault")()


_PROPAGATING = ("AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
                "UnrecognizedClientException")


def _until_permitted(fn, attempts: int = 10):
    """Run ``fn`` until a newly created role, session or grant takes effect."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _worker_role(ctx, iam, prefix: str, allowed: list[str], domain_arn: str) -> str:
    """Create an assumable role allowed only ``allowed`` in the domain; return its ARN."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "swf"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": allowed, "Resource": domain_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="worker", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="worker"),
                             "NoSuchEntity"))
    return arn


def _as_worker(ctx, role_arn: str):
    """An SWF client signed as a new session of ``role_arn``, and that session's ARN."""
    creds = _until_permitted(lambda: ctx.client("sts").assume_role(
        RoleArn=role_arn, RoleSessionName=ctx.unique_name("worker-"))["Credentials"])
    keys = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }
    who = _until_permitted(lambda: ctx.client("sts", creds=keys).get_caller_identity()["Arn"])
    return ctx.client("swf", creds=keys), who


def _events(swf, domain: str, execution: dict, event_type: str) -> list[dict]:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution=execution)
    return [e for p in pages for e in p["events"] if e["eventType"] == event_type]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker role without swf:RespondActivityTaskFailed is refused with AccessDeniedException and
    the task stays open; a twin role granted the action fails it with its reason and details.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dev-iam.policies.html
    """
    swf = ctx.client("swf")
    iam = ctx.client("iam")
    domain = _ensure_domain(swf)
    domain_arn_tail = f":{ctx.account}:/domain/{domain}"
    domain_arn = f"arn:aws:swf:{ctx.region}{domain_arn_tail}"
    # Twin worker roles differ only in swf:RespondActivityTaskFailed.
    denied_arn = _worker_role(ctx, iam, "sim2real-swf-actfail-deny-",
                              ["swf:RecordActivityTaskHeartbeat"], domain_arn)
    granted_arn = _worker_role(ctx, iam, "sim2real-swf-actfail-allow-",
                               ["swf:RecordActivityTaskHeartbeat", "swf:RespondActivityTaskFailed"],
                               domain_arn)
    decisions = ctx.unique_name("sim2real-swf-actfail-dtl-")
    work = ctx.unique_name("sim2real-swf-actfail-atl-")

    wf_type = {"name": ctx.unique_name("sim2real-swf-actfail-wf-"), "version": "v1"}
    swf.register_workflow_type(domain=domain, **wf_type)
    ctx.on_cleanup(lambda r=dict(wf_type): _retire(swf, domain, "workflow", r))
    act_type = {"name": ctx.unique_name("sim2real-swf-actfail-act-"), "version": "v1"}
    swf.register_activity_type(domain=domain, **act_type)
    ctx.on_cleanup(lambda r=dict(act_type): _retire(swf, domain, "activity", r))

    workflow_id = ctx.unique_name("sim2real-swf-actfail-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList={"name": decisions},
        executionStartToCloseTimeout="900", taskStartToCloseTimeout="60", childPolicy="TERMINATE",
    )["runId"]
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id),
        "UnknownResourceFault"))
    execution = {"workflowId": workflow_id, "runId": run_id}

    decision = swf.poll_for_decision_task(domain=domain, taskList={"name": decisions})
    assert decision.get("taskToken"), f"no decision task was handed out: {decision!r}"
    swf.respond_decision_task_completed(taskToken=decision["taskToken"], decisions=[{
        "decisionType": "ScheduleActivityTask",
        "scheduleActivityTaskDecisionAttributes": {
            "activityType": act_type, "activityId": "step-1", "taskList": {"name": work},
            "scheduleToCloseTimeout": "600", "scheduleToStartTimeout": "300",
            "startToCloseTimeout": "300", "heartbeatTimeout": "300",
        },
    }])
    task = swf.poll_for_activity_task(domain=domain, taskList={"name": work})
    token = task.get("taskToken")
    assert token and task.get("activityId") == "step-1", f"activity task not delivered: {task!r}"

    worker, caller = _as_worker(ctx, denied_arn)
    partition = caller.split(":")[1]

    # Positive control: the role's granted heartbeat on the same token is accepted.
    beat = _until_permitted(lambda: worker.record_activity_task_heartbeat(taskToken=token))
    assert beat["cancelRequested"] is False, f"heartbeat reported {beat!r}, expected no cancel"

    code, message = _error(lambda: worker.respond_activity_task_failed(
        taskToken=token, reason="disk-full", details="refused attempt"))
    expected = (
        f"User: {caller} is not authorized to perform: swf:RespondActivityTaskFailed on resource: "
        f"arn:{partition}:swf:{ctx.region}{domain_arn_tail} because no identity-based policy "
        f"allows the swf:RespondActivityTaskFailed action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"RespondActivityTaskFailed without permission gave {(code, message)!r}, expected "
        f"{('AccessDeniedException', expected)!r}"
    )
    failed = _events(swf, domain, execution, "ActivityTaskFailed")
    assert failed == [], f"the refused failure was recorded anyway: {failed!r}"
    pending = swf.describe_workflow_execution(domain=domain, execution=execution)
    open_acts = pending["openCounts"]["openActivityTasks"]
    assert open_acts == 1, f"openActivityTasks is {open_acts!r} after the refusal, expected 1"

    granted, _ = _as_worker(ctx, granted_arn)
    _until_permitted(lambda: granted.respond_activity_task_failed(
        taskToken=token, reason="disk-full", details="granted attempt"))

    failed = [e["activityTaskFailedEventAttributes"]
              for e in _events(swf, domain, execution, "ActivityTaskFailed")]
    assert len(failed) == 1, f"expected one ActivityTaskFailed event, history holds {failed!r}"
    got = (failed[0].get("reason"), failed[0].get("details"))
    assert got == ("disk-full", "granted attempt"), (
        f"ActivityTaskFailed carries {got!r}, expected ('disk-full', 'granted attempt')"
    )
    scheduled = _events(swf, domain, execution, "ActivityTaskScheduled")
    assert failed[0]["scheduledEventId"] == scheduled[0]["eventId"], (
        f"failure names scheduledEventId {failed[0]['scheduledEventId']!r}, "
        f"the schedule event is {scheduled[0]['eventId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
