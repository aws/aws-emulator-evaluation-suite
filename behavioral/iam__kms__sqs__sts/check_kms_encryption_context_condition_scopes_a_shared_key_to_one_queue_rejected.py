"""kms-encryption-context-condition-scopes-a-shared-key-to-one-queue-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kms-encryption-context-condition-scopes-a-shared-key-to-one-queue-rejected"
GROUP = "overly-permissive"
SERVICES = ["iam", "kms", "sqs", "sts"]

_SESSION = "sim2real-queue-context"
_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_CONTEXT_KEY = "kms:EncryptionContext:aws:sqs:arn"
_KMS_DENIAL = re.compile(
    r"User: \S+ is not authorized to perform: (?P<action>kms:[A-Za-z]+) on resource: (?P<resource>\S+)(?: .*)?",
    re.DOTALL,
)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SQS binds each queue's ARN into the KMS encryption context, so a key grant conditioned on one
    queue's ARN lets a role send to that queue but not to a second queue sharing the key, which stays
    empty; a twin whose condition lists both queues sends to the second.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-key-management.html
    """
    sqs = ctx.client("sqs")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-qctx-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, once both queues are gone.
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))

    urls, arns = [], []
    for label in ("scoped", "outside"):
        url = sqs.create_queue(
            QueueName=ctx.unique_name(f"sim2real-xsvc-qctx-{label}-"),
            Attributes={"KmsMasterKeyId": key_arn, "KmsDataKeyReusePeriodSeconds": "60"},
            tags={"sim2real": CHECK},
        )["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: _delete_queue_and_wait(sqs, u), *_GONE_QUEUE))
        urls.append(url)
        arns.append(sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"])
    scoped_url, outside_url = urls

    one_queue = _make_role(ctx, iam, "sim2real-xsvc-qctx-one-", arns, key_arn, [arns[0]])
    both_queues = _make_role(ctx, iam, "sim2real-xsvc-qctx-both-", arns, key_arn, arns)
    one_sqs = ctx.client("sqs", creds=_session_creds(ctx, one_queue))
    both_sqs = ctx.client("sqs", creds=_session_creds(ctx, both_queues))

    # Control: the queue named in the condition takes the role's message.
    body = f"in-scope-é中-{uuid.uuid4()}"
    started = time.monotonic()
    _until_sent(lambda: one_sqs.send_message(QueueUrl=scoped_url, MessageBody=body))
    got = _drain(sqs, scoped_url, 1)
    latency = time.monotonic() - started
    assert got == [body], f"the in-scope queue delivered {got!r}, expected [{body!r}]"

    refused = _denial(*_kms_refusal(lambda: one_sqs.send_message(QueueUrl=outside_url, MessageBody="out-of-scope")))
    expected = ("KMS.AccessDeniedException", "kms:GenerateDataKey", key_arn)
    assert refused == expected, f"the send to the queue outside the condition gave {refused!r}, expected {expected!r}"
    window = max(10.0, 3 * latency)
    held = _drain(sqs, outside_url, 1, budget_s=window)
    assert held == [], f"the refused send must enqueue nothing; over {window:.0f}s the queue held {held!r}"

    # Twin: listing the second queue's ARN in the same condition admits the identical send.
    twin_body = f"twin-in-scope-{uuid.uuid4()}"
    _until_sent(lambda: both_sqs.send_message(QueueUrl=outside_url, MessageBody=twin_body))
    got = _drain(sqs, outside_url, 1)
    assert got == [twin_body], f"the twin's send to the second queue delivered {got!r}, expected [{twin_body!r}]"


def _make_role(ctx, iam, prefix, queue_arns, key_arn, context_arns):
    """A role this account may assume: SendMessage on the queues, the key only for ``context_arns``."""
    role = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns},
            {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": key_arn,
             "Condition": {"StringEquals": {_CONTEXT_KEY: context_arns}}},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="producer", PolicyDocument=json.dumps(doc))
    return f"arn:aws:iam::{ctx.account}:role/{role}"


def _remove_role(iam, role):
    for policy_name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy_name)
    iam.delete_role(RoleName=role)


def _delete_queue_and_wait(sqs, url):
    """Delete the queue, then poll until it no longer resolves, so the key outlives it."""
    sqs.delete_queue(QueueUrl=url)
    for attempt in range(10):
        try:
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE_QUEUE:
                return
            raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"queue still resolves after its delete: {url!r}")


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


def _until_sent(call):
    """``call()`` retried while a new role's grants are still propagating to SQS or KMS."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "KMS.AccessDeniedException") or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the send never became allowed")


def _kms_refusal(call):
    """The refusal ``call()`` raises once its SendMessage grant has propagated."""
    for attempt in range(10):
        code, message = _refusal(call)
        if code != "AccessDenied":
            break
        time.sleep(min(2 ** attempt, 15))
    return code, message


def _denial(code, message):
    """``(code, action, resource)`` named by a KMS authorization refusal; any other message fails."""
    found = _KMS_DENIAL.fullmatch(message or "")
    assert found, f"the refusal {(code, message)!r} does not name a denied KMS action and resource"
    return code, found["action"], found["resource"]


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; a success fails with what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _drain(sqs, url, want, budget_s=40.0):
    """Bodies received (and deleted) from ``url`` until ``want`` arrive or the budget ends."""
    bodies = []
    deadline = time.monotonic() + budget_s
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
