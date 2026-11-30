"""list-queues-granted-only-by-queue-policy-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-queues-granted-only-by-queue-policy-denied"
GROUP = "overly-permissive"
SERVICES = ["iam", "sqs", "sts"]

GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
SESSION_NAME = "sim2real-lq-qpolicy"


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A queue policy granting a role sqs:ListQueues and sqs:SendMessage lets it send but not list:
    ListQueues is refused until an identity policy grants it, then lists the queue.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-using-identity-based-policies.html
    """
    iam = ctx.client("iam")
    admin_sqs = ctx.client("sqs")
    account, region = ctx.account, ctx.region

    queue_name = ctx.unique_name("sim2real-xsvc-lqqp-")
    queue_url = admin_sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: admin_sqs.delete_queue(QueueUrl=queue_url), GONE_QUEUE))
    queue_arn = f"arn:aws:sqs:{region}:{account}:{queue_name}"

    role_name = ctx.unique_name("sim2real-xsvc-lqqp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    # The queue policy is the only grant the role holds until the restore step below.
    queue_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "RoleSendAndList",
                "Effect": "Allow",
                "Principal": {"AWS": role_arn},
                "Action": ["sqs:SendMessage", "sqs:ListQueues"],
                "Resource": queue_arn,
            }
        ],
    }
    # A freshly created role can be unknown to SQS's principal check for a few seconds.
    _retry_on(
        lambda: admin_sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(queue_policy)}),
        "InvalidAttributeValue",
        ctx,
    )

    role_sqs = ctx.client("sqs", creds=_assume(ctx, role_arn))

    # Positive control: the queue policy's SendMessage grant is honoured for the role.
    body = f"sent-under-queue-policy-{queue_name}"
    _retry_on(lambda: role_sqs.send_message(QueueUrl=queue_url, MessageBody=body), "AccessDenied", ctx)
    received = _receive_bodies(admin_sqs, queue_url, ctx)
    assert received == [body], f"the queue should hold exactly the role's message {body!r}, got {received!r}"

    caller = f"arn:aws:sts::{account}:assumed-role/{role_name}/{SESSION_NAME}"
    error = _refusal(lambda: role_sqs.list_queues(QueueNamePrefix=queue_name))
    expected = (
        "AccessDenied",
        f"User: {caller} is not authorized to perform: sqs:listqueues on resource: "
        f"arn:aws:sqs:{region}:{account}: because no identity-based policy allows the sqs:listqueues action",
    )
    assert error == expected, f"ListQueues granted only by the queue policy: expected {expected!r}, got {error!r}"

    # The refusal changed nothing: the queue and its policy are still in place.
    attrs = admin_sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["Policy"])["Attributes"]
    kept = json.loads(attrs["Policy"])["Statement"][0]["Action"]
    assert sorted(kept) == ["sqs:ListQueues", "sqs:SendMessage"], f"queue policy actions changed: {kept!r}"

    # Restore: the same request succeeds once an identity policy grants sqs:ListQueues.
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="list-queues",
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sqs:ListQueues", "Resource": "*"}]}
        ),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="list-queues"), "NoSuchEntity")
    )
    listed = _retry_on(lambda: role_sqs.list_queues(QueueNamePrefix=queue_name), "AccessDenied", ctx)
    urls = listed.get("QueueUrls")
    assert urls == [queue_url], f"ListQueues under the identity grant should return only {queue_url!r}, got {urls!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure except the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _retry_on(fn, code: str, ctx, attempts: int = 10):
    """Call ``fn`` until it stops raising ``code`` (IAM propagation), with bounded backoff."""
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1 or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"call still refused with {code} after {attempts} attempts")


def _assume(ctx, role_arn: str) -> dict:
    sts = ctx.client("sts")
    out = _retry_on(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION_NAME), "AccessDenied", ctx)
    c = out["Credentials"]
    return {
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _receive_bodies(sqs, queue_url: str, ctx) -> list:
    """Bodies read from the queue until one arrives or the bounded wait ends."""
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        msgs = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
        if msgs or time.monotonic() > deadline:
            return [m["Body"] for m in msgs]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
