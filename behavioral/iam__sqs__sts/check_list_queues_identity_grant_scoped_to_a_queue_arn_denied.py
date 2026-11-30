"""list-queues-identity-grant-scoped-to-a-queue-arn-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-queues-identity-grant-scoped-to-a-queue-arn-denied"
GROUP = "overly-permissive"
SERVICES = ["iam", "sqs", "sts"]

GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
SESSION_NAME = "sim2real-lq-scoped"
POLICY_NAME = "list-queues-grant"


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An identity policy allowing sqs:ListQueues on one queue's ARN does not authorize ListQueues,
    while the same grant on the regional arn:aws:sqs:<region>:<account>:* resource lists that queue.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-api-permissions-reference.html
    """
    iam = ctx.client("iam")
    admin_sqs = ctx.client("sqs")
    account, region = ctx.account, ctx.region

    queue_name = ctx.unique_name("sim2real-xsvc-lqscope-")
    queue_url = admin_sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: admin_sqs.delete_queue(QueueUrl=queue_url), GONE_QUEUE))
    queue_arn = f"arn:aws:sqs:{region}:{account}:{queue_name}"

    role_name = ctx.unique_name("sim2real-xsvc-lqscope-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    def grant(list_resource: str) -> None:
        doc = {
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "Attrs", "Effect": "Allow", "Action": "sqs:GetQueueAttributes", "Resource": queue_arn},
                {"Sid": "List", "Effect": "Allow", "Action": "sqs:ListQueues", "Resource": list_resource},
            ],
        }
        iam.put_role_policy(RoleName=role_name, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(doc))

    grant(queue_arn)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=POLICY_NAME), "NoSuchEntity"))
    role_sqs = ctx.client("sqs", creds=_assume(ctx, role_arn=f"arn:aws:iam::{account}:role/{role_name}"))

    # Positive control: the same policy's queue-scoped GetQueueAttributes grant is in effect.
    attrs = _retry_on(
        lambda: role_sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"]), "AccessDenied", ctx
    )["Attributes"]
    assert attrs.get("QueueArn") == queue_arn, f"QueueArn should be {queue_arn!r}, got {attrs!r}"

    caller = f"arn:aws:sts::{account}:assumed-role/{role_name}/{SESSION_NAME}"
    error = _refusal(lambda: role_sqs.list_queues(QueueNamePrefix=queue_name))
    expected = (
        "AccessDenied",
        f"User: {caller} is not authorized to perform: sqs:listqueues on resource: "
        f"arn:aws:sqs:{region}:{account}: because no identity-based policy allows the sqs:listqueues action",
    )
    assert error == expected, f"ListQueues granted on the queue ARN: expected {expected!r}, got {error!r}"

    # The refusal is not a stale policy: the stored grant still names the queue ARN.
    stored = iam.get_role_policy(RoleName=role_name, PolicyName=POLICY_NAME)["PolicyDocument"]
    list_stmt = [s for s in stored["Statement"] if s.get("Sid") == "List"]
    assert list_stmt and list_stmt[0]["Resource"] == queue_arn, f"stored ListQueues grant: {list_stmt!r}"

    # The legal neighbour: the regional wildcard resource authorizes the identical request.
    grant(f"arn:aws:sqs:{region}:{account}:*")
    listed = _retry_on(lambda: role_sqs.list_queues(QueueNamePrefix=queue_name), "AccessDenied", ctx)
    urls = listed.get("QueueUrls")
    assert urls == [queue_url], f"ListQueues on the regional resource should return only {queue_url!r}, got {urls!r}"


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
