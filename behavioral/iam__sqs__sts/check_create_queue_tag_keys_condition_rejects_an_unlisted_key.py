"""create-queue-tag-keys-condition-rejects-an-unlisted-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-tag-keys-condition-rejects-an-unlisted-key"
GROUP = "overly-permissive"
SERVICES = ["iam", "sqs", "sts"]

GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
SESSION_NAME = "sim2real-cq-tagkeys"
ALLOWED_KEYS = ["sim2real", "costcenter"]


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """With sqs:CreateQueue allowed only when ForAllValues aws:TagKeys is within {sim2real, costcenter},
    a queue tagged with those keys is created and one adding a third key is refused and never exists.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_sqs.html
    """
    iam = ctx.client("iam")
    admin_sqs = ctx.client("sqs")
    account, region = ctx.account, ctx.region

    role_name = ctx.unique_name("sim2real-xsvc-cqtk-role-")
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
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "CreateWithListedKeysOnly",
                "Effect": "Allow",
                "Action": "sqs:CreateQueue",
                "Resource": f"arn:aws:sqs:{region}:{account}:sim2real-xsvc-cqtk-*",
                "Condition": {"ForAllValues:StringEquals": {"aws:TagKeys": ALLOWED_KEYS}},
            },
            {
                "Sid": "TagOnCreate",
                "Effect": "Allow",
                "Action": "sqs:TagQueue",
                "Resource": f"arn:aws:sqs:{region}:{account}:sim2real-xsvc-cqtk-*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="tag-keys-gate", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="tag-keys-gate"), "NoSuchEntity")
    )
    role_sqs = ctx.client("sqs", creds=_assume(ctx, f"arn:aws:iam::{account}:role/{role_name}"))

    # Positive control: tags drawn only from the listed keys satisfy the condition.
    ok_name = ctx.unique_name("sim2real-xsvc-cqtk-ok-")
    ctx.on_cleanup(_delete_named_queue(admin_sqs, ok_name))
    ok_tags = {"sim2real": CHECK, "costcenter": "cc-100"}
    ok_url = _retry_on(lambda: role_sqs.create_queue(QueueName=ok_name, tags=ok_tags), "AccessDenied", ctx)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: admin_sqs.delete_queue(QueueUrl=ok_url), GONE_QUEUE))
    live = _poll_tags(admin_sqs, ok_url, ok_tags, ctx)
    assert live == ok_tags, f"queue created under the condition should carry {ok_tags!r}, got {live!r}"

    # One unlisted key alongside the listed ones fails ForAllValues.
    bad_name = ctx.unique_name("sim2real-xsvc-cqtk-bad-")
    ctx.on_cleanup(_delete_named_queue(admin_sqs, bad_name))
    bad_tags = {"sim2real": CHECK, "costcenter": "cc-100", "owner": "team-a"}
    error = _refusal(lambda: role_sqs.create_queue(QueueName=bad_name, tags=bad_tags))
    caller = f"arn:aws:sts::{account}:assumed-role/{role_name}/{SESSION_NAME}"
    expected = (
        "AccessDenied",
        f"User: {caller} is not authorized to perform: sqs:createqueue on resource: "
        f"arn:aws:sqs:{region}:{account}:{bad_name} because no identity-based policy allows the sqs:createqueue action",
    )
    assert error == expected, f"CreateQueue with an unlisted tag key: expected {expected!r}, got {error!r}"

    # Effect absent: the refused request created no queue.
    lookup = _refusal(lambda: admin_sqs.get_queue_url(QueueName=bad_name))
    assert lookup == (GONE_QUEUE, "The specified queue does not exist."), f"refused queue lookup: {lookup!r}"

    # Dropping only the unlisted key makes the identical name creatable.
    retry_tags = {"sim2real": CHECK, "costcenter": "cc-200"}
    bad_url = role_sqs.create_queue(QueueName=bad_name, tags=retry_tags)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: admin_sqs.delete_queue(QueueUrl=bad_url), GONE_QUEUE))
    live = _poll_tags(admin_sqs, bad_url, retry_tags, ctx)
    assert live == retry_tags, f"queue created after dropping the key should carry {retry_tags!r}, got {live!r}"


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


def _delete_named_queue(sqs, name: str):
    """A cleanup deleting queue ``name`` when it exists, so a wrongly accepted create is removed too."""
    return _teardown(lambda: sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=name)["QueueUrl"]), GONE_QUEUE)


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


def _poll_tags(sqs, queue_url: str, want: dict, ctx) -> dict:
    """The queue's tags, re-read until they equal ``want`` or the bounded wait ends.

    A queue created moments ago can read as not existing until the create has propagated.
    """
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        try:
            live = sqs.list_queue_tags(QueueUrl=queue_url).get("Tags", {})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != GONE_QUEUE or time.monotonic() > deadline:
                raise
            live = None
        if live == want or time.monotonic() > deadline:
            return live
        time.sleep(1.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
