"""get-queue-url-by-name-denied-to-a-send-only-role-while-a-granted-twin-resolves."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-queue-url-by-name-denied-to-a-send-only-role-while-a-granted-twin-resolves"
GROUP = "overly-permissive"
SERVICES = ["iam", "sqs", "sts"]

_SESSION = "sim2real-name-lookup"
_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A send-only role reaches a queue by URL, but its lookup by name is refused with the missing-queue
    code and a message unlike a never-created name's; a twin granted sqs:GetQueueUrl resolves the
    name to the queue's own URL and a send through it arrives.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/troubleshooting-access-denied.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    name = ctx.unique_name("sim2real-xsvc-lookup-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE_QUEUE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    send_only = _make_role(ctx, iam, "sim2real-xsvc-sendonly-", ["sqs:SendMessage"], queue_arn)
    lookup = _make_role(ctx, iam, "sim2real-xsvc-lookup-", ["sqs:GetQueueUrl", "sqs:SendMessage"], queue_arn)
    send_sqs = ctx.client("sqs", creds=_session_creds(ctx, send_only))
    lookup_sqs = ctx.client("sqs", creds=_session_creds(ctx, lookup))
    missing = "AWS.SimpleQueueService.NonExistentQueue"

    # Controls: the send grant alone reaches the queue by URL, and the twin holding
    # sqs:GetQueueUrl resolves the name to the queue's own URL and sends through it.
    by_url = f"sent-by-url-{name}"
    _retry_denied(lambda: send_sqs.send_message(QueueUrl=url, MessageBody=by_url), "AccessDenied")
    got = _drain(sqs, url, 1)
    assert got == [by_url], f"the send by URL delivered {got!r}, expected [{by_url!r}]"
    resolved = _retry_denied(lambda: lookup_sqs.get_queue_url(QueueName=name), missing)["QueueUrl"]
    assert resolved == url, f"the granted lookup resolved {name!r} to {resolved!r}, expected {url!r}"
    by_name = f"sent-by-resolved-name-{name}"
    lookup_sqs.send_message(QueueUrl=resolved, MessageBody=by_name)
    got = _drain(sqs, url, 1)
    assert got == [by_name], f"the send through the resolved URL delivered {got!r}, expected [{by_name!r}]"

    # A denied lookup answers with the missing-queue code; its message, unlike a missing name's,
    # also allows for a lack of access.
    denied = _refusal(lambda: send_sqs.get_queue_url(QueueName=name))
    expected = (missing, "The specified queue does not exist or you do not have access to it.")
    assert denied == expected, f"the name lookup without sqs:GetQueueUrl gave {denied!r}, expected {expected!r}"
    never_created = _refusal(lambda: send_sqs.get_queue_url(QueueName=f"{name}-absent"))
    expected = (missing, "The specified queue does not exist.")
    assert never_created == expected, (
        f"the lookup of a name never created gave {never_created!r}, expected {expected!r}"
    )


def _make_role(ctx, iam, prefix, actions, queue_arn):
    """A role this account may assume, allowed ``actions`` on the queue alone; returns its ARN."""
    role = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    _put_allow(iam, role, "queue-access", actions, queue_arn)
    return f"arn:aws:iam::{ctx.account}:role/{role}"


def _put_allow(iam, role, policy_name, actions, resource):
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}]}
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(doc))


def _remove_role(iam, role):
    for policy_name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy_name)
    iam.delete_role(RoleName=role)


def _session_creds(ctx, role_arn):
    """Credentials of a fresh session on ``role_arn``; a new trust policy is retried while it propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("AssumeRole never succeeded")


def _retry_denied(call, code):
    """``call()`` retried while it answers ``code``: a new inline policy takes effect after a delay."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 45))
    raise AssertionError(f"still {code} after 10 attempts")


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; a success fails with what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _drain(sqs, url, want):
    """Bodies received (and deleted) from ``url`` until ``want`` arrive or 40 s pass."""
    bodies = []
    deadline = time.monotonic() + 40.0
    while len(bodies) < want and time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for m in resp.get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
