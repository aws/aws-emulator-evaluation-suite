"""sqs-esm-role-without-get-queue-attributes-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-role-without-get-queue-attributes-rejected"
GROUP = "event-source-mapping"
SERVICES = ["lambda", "sqs"]

_SOURCE = "def main(event, context):\n    return None\n"
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "lambda.amazonaws.com"}}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _grant(queue_arn: str, *sqs_actions: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": list(sqs_actions), "Resource": queue_arn}]})


def _mapping_call(lam, queue_arn: str, fn: str):
    """``(code, message)`` of a refused disabled-mapping create, or the created mapping."""
    try:
        return lam.create_event_source_mapping(
            EventSourceArn=queue_arn, FunctionName=fn, Enabled=False, BatchSize=5)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _drop_mapping(lam, uuid: str) -> None:
    lam.delete_event_source_mapping(UUID=uuid)
    for attempt in range(10):
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 4))
    raise AssertionError("the deleted mapping was still readable after ten reads")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Lambda refuses an SQS mapping whose execution role can receive and delete but not call
    sqs:GetQueueAttributes, and the same request is accepted once the role grants that action.
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-noattr-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-noattr-r-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="consume",
                        PolicyDocument=_grant(queue_arn, "sqs:ReceiveMessage", "sqs:DeleteMessage"))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="consume"),
                             "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _SOURCE)
    fn = ctx.unique_name("sim2real-xsvc-noattr-f-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="app.main", Code={"ZipFile": buf.getvalue()},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if "cannot be assumed" not in exc.response["Error"].get("Message", ""):
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("Lambda never accepted the new execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    refused = ("InvalidParameterValueException",
               "The function execution role does not have permissions to call "
               "GetQueueAttributes on SQS")
    got = None
    for attempt in range(10):
        got = _mapping_call(lam, queue_arn, fn)
        if isinstance(got, dict):
            ctx.on_cleanup(_teardown(lambda u=got["UUID"]: _drop_mapping(lam, u),
                                     "ResourceNotFoundException"))
            raise AssertionError(
                f"a role without sqs:GetQueueAttributes got a mapping in state {got['State']!r}")
        # Granted receive or delete permissions may still be propagating.
        if "ReceiveMessage" in got[1] or "DeleteMessage" in got[1]:
            time.sleep(min(2 ** attempt, 15))
            continue
        break
    assert got == refused, f"a role without sqs:GetQueueAttributes was refused with {got!r}"
    left = lam.list_event_source_mappings(EventSourceArn=queue_arn, FunctionName=fn)
    assert left["EventSourceMappings"] == [], (
        f"{len(left['EventSourceMappings'])} mapping(s) exist after the refusal")

    iam.put_role_policy(RoleName=role, PolicyName="consume", PolicyDocument=_grant(
        queue_arn, "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"))
    for attempt in range(10):
        got = _mapping_call(lam, queue_arn, fn)
        if isinstance(got, dict) or got != refused:
            break
        time.sleep(min(2 ** attempt, 15))
    assert isinstance(got, dict), f"with GetQueueAttributes granted the create still gave {got!r}"
    uuid = got["UUID"]
    ctx.on_cleanup(_teardown(lambda u=uuid: _drop_mapping(lam, u), "ResourceNotFoundException"))

    state = None
    for attempt in range(10):
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Disabled":
            break
        time.sleep(min(2 ** attempt, 15))
    assert state == "Disabled", f"the disabled mapping settled in {state!r}, expected 'Disabled'"
    listed = lam.list_event_source_mappings(EventSourceArn=queue_arn, FunctionName=fn)
    assert [m["UUID"] for m in listed["EventSourceMappings"]] == [uuid], (
        f"listing shows {len(listed['EventSourceMappings'])} mapping(s), expected the one created")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
