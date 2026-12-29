"""send-to-a-queue-whose-key-policy-denies-generate-data-key-rejected-until-allowed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-to-a-queue-whose-key-policy-denies-generate-data-key-rejected-until-allowed"
GROUP = "server-side-encryption"
SERVICES = ["kms", "sqs"]

_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_KMS_DENIED = "KMS.AccessDeniedException"


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _policy(account_root: str, deny_generate: bool) -> str:
    statements = [{
        "Sid": "AccountAdministers",
        "Effect": "Allow",
        "Principal": {"AWS": account_root},
        "Action": "kms:*",
        "Resource": "*",
    }]
    if deny_generate:
        statements.append({
            "Sid": "NoNewDataKeys",
            "Effect": "Deny",
            "Principal": {"AWS": account_root},
            "Action": "kms:GenerateDataKey",
            "Resource": "*",
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _schedule_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _create_key(ctx, kms, policy: str, label: str) -> str:
    key = kms.create_key(
        Description=f"sim2real {label} key for {CHECK}",
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=policy,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_deletion(kms, k))
    return key["Arn"]


def _delete_queue_and_wait(sqs, url: str, name: str, budget_s: float = 25.0) -> None:
    """Delete the queue, then poll GetQueueUrl until it is gone, so its key outlives it."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NO_QUEUE:
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sqs.get_queue_url(QueueName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NO_QUEUE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"queue {name!r} still resolvable {budget_s:.0f}s after DeleteQueue")
        time.sleep(2)


def _create_queue(ctx, sqs, key_arn: str, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    url = sqs.create_queue(
        QueueName=name, Attributes={"KmsMasterKeyId": key_arn}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url, n=name: _delete_queue_and_wait(sqs, u, n))
    assert url.endswith(f"/{ctx.account}/{name}"), f"QueueUrl {url!r} does not end in the account and name"
    return url, name


def _send_error(fn) -> tuple[str, str]:
    """The (Code, Message) of the ClientError ``fn`` raises. An unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the send to be refused, but it succeeded: {result!r}")


def _drain_until(sqs, url: str, body: str, budget_s: float) -> set:
    """Receive and delete until ``body`` arrives, then one more read; every body seen."""
    deadline = time.monotonic() + budget_s
    seen: set = set()
    while body not in seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"{body!r} never arrived within {budget_s:.0f}s; saw {sorted(seen)!r}")
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
            "Messages", []
        ):
            seen.add(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    ):
        seen.add(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


def _send_once_allowed(sqs, url: str, body: str, budget_s: float) -> dict:
    """SendMessage, retried only on the KMS refusal while the restored key policy propagates."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            return sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _KMS_DENIED or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("the restored key policy still refused the send after 10 attempts")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A key policy that explicitly denies kms:GenerateDataKey makes SendMessage to a queue using that
    key fail with KMS.AccessDeniedException and enqueue nothing, while a twin key without the deny
    serves its queue; once the deny is removed the same send is accepted and delivered.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-key-management.html
    """
    sqs = ctx.client("sqs")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"

    open_key = _create_key(ctx, kms, _policy(root, deny_generate=False), "twin")
    denied_key = _create_key(ctx, kms, _policy(root, deny_generate=True), "denied")
    open_url, open_name = _create_queue(ctx, sqs, open_key, "kmstwin")
    denied_url, denied_name = _create_queue(ctx, sqs, denied_key, "kmsdeny")

    twin_body = "sent-under-a-key-that-allows-data-keys"
    sqs.send_message(QueueUrl=open_url, MessageBody=twin_body)
    twin_seen = _drain_until(sqs, open_url, twin_body, _budget(ctx, 60.0))
    assert twin_seen == {twin_body}, f"the twin queue delivered {sorted(twin_seen)!r}"

    refused_body = "sent-while-the-key-policy-denies-data-keys"
    code, message = _send_error(lambda: sqs.send_message(QueueUrl=denied_url, MessageBody=refused_body))
    region = sqs.meta.region_name
    assert code == _KMS_DENIED, f"refused send gave code {code!r}, expected {_KMS_DENIED!r}"
    # Only the authorization id and the KMS request id vary per request; every other byte is fixed.
    ids = re.search(
        r"authorization-details/([a-z0-9]+) .* Request ID: "
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12});",
        message,
    )
    assert ids, f"refused send gave message {message!r} with no authorization or request id"
    auth_id, request_id = ids.groups()
    expected = (
        f"User: {caller} is not authorized to perform: kms:GenerateDataKey on resource: {denied_key} "
        "with an explicit deny in a resource-based policy. Go to "
        f"https://{region}.console.aws.amazon.com/iam/home?region={region}#/authorization-details/{auth_id} "
        "for complete details, or call the GetRequestAuthorizationDetails API with the following "
        f"authorization id: {auth_id} (Service: AWSKMS; Status Code: 400; Error Code: AccessDeniedException; "
        f"Request ID: {request_id}; Proxy: null)"
    )
    assert message == expected, f"refused send gave message {message!r}, expected {expected!r}"

    kms.put_key_policy(KeyId=denied_key, PolicyName="default", Policy=_policy(root, deny_generate=False))
    allowed_body = "sent-after-the-deny-was-removed"
    _send_once_allowed(sqs, denied_url, allowed_body, _budget(ctx, 240.0))
    seen = _drain_until(sqs, denied_url, allowed_body, _budget(ctx, 60.0))
    assert refused_body not in seen, f"the refused send was delivered: {sorted(seen)!r}"
    assert seen == {allowed_body}, f"the queue delivered {sorted(seen)!r}, expected only {allowed_body!r}"

    # Both queues are gone before their keys are scheduled for deletion.
    _delete_queue_and_wait(sqs, denied_url, denied_name, _budget(ctx, 90.0))
    _delete_queue_and_wait(sqs, open_url, open_name, _budget(ctx, 90.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
