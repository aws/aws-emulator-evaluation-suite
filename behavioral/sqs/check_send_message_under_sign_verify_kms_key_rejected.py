"""send-message-under-sign-verify-kms-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-under-sign-verify-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["sqs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_key(ctx, kms, spec: str, usage: str, label: str) -> str:
    """A key of this run, scheduled for deletion once every queue using it is gone."""
    key = kms.create_key(
        KeySpec=spec,
        KeyUsage=usage,
        Description=f"sim2real {label} key for {CHECK}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    assert key["KeyUsage"] == usage, f"{label} key came back with usage {key['KeyUsage']!r}"
    return key["Arn"]


def _delete_queue_and_wait(sqs, url: str) -> None:
    """Delete the queue, then read until SQS no longer resolves it, so its key outlives it."""
    sqs.delete_queue(QueueUrl=url)
    name = url.rsplit("/", 1)[-1]
    for attempt in range(10):
        try:
            sqs.get_queue_url(QueueName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError(f"queue {name!r} still resolves after its delete")


def _make_queue(ctx, sqs, name: str, key_arn: str) -> str:
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"KmsMasterKeyId": key_arn},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: _delete_queue_and_wait(sqs, u), *_GONE))
    return url


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the send to be refused, but it was accepted: {result!r}")


def _bodies(sqs, url: str, want: int) -> set[str]:
    """Distinct bodies received from ``url`` over a bounded long-poll, each one deleted."""
    seen: set[str] = set()
    for _ in range(4):
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5, VisibilityTimeout=60
        ).get("Messages", [])
        for m in msgs:
            seen.add(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if len(seen) >= want:
            break
    return seen


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendMessage to a queue whose KMS key is a sign/verify key fails with KmsInvalidKeyUsage
    and stores nothing, while the same send to a queue under a symmetric key is delivered.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessage.html
    """
    sqs = ctx.client("sqs")
    kms = ctx.client("kms")

    sym_arn = _make_key(ctx, kms, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", "symmetric")
    sign_arn = _make_key(ctx, kms, "ECC_NIST_P256", "SIGN_VERIFY", "signing")

    good_url = _make_queue(ctx, sqs, ctx.unique_name("sim2real-sqs-symkey-"), sym_arn)
    bad_url = _make_queue(ctx, sqs, ctx.unique_name("sim2real-sqs-signkey-"), sign_arn)

    attrs = sqs.get_queue_attributes(QueueUrl=bad_url, AttributeNames=["KmsMasterKeyId"])
    held = attrs["Attributes"].get("KmsMasterKeyId")
    assert held == sign_arn, f"the queue holds key {held!r}, not the signing key it was created with"

    body = f"payload for {CHECK}"
    sent = sqs.send_message(QueueUrl=good_url, MessageBody=body)
    assert sent.get("MessageId"), f"the send under the symmetric key returned no MessageId: {sent!r}"
    got = _bodies(sqs, good_url, 1)
    assert got == {body}, f"the queue under the symmetric key returned bodies {got!r}"

    code, message = _refusal(lambda: sqs.send_message(QueueUrl=bad_url, MessageBody=body))
    # The message quotes the KMS request id of the GenerateDataKey call SQS made.
    kms_request_id = message.partition("; Request ID: ")[2].partition(";")[0]
    assert _UUID.fullmatch(kms_request_id), (
        f"the refusal names no KMS request id of UUID shape: {message!r}"
    )
    expected = (
        f"{sign_arn} key usage is SIGN_VERIFY which is not valid for GenerateDataKey. "
        "(Service: AWSKMS; Status Code: 400; Error Code: InvalidKeyUsageException; "
        f"Request ID: {kms_request_id}; Proxy: null)"
    )
    assert (code, message) == ("KMS.InvalidKeyUsageException", expected), (
        f"the send under the signing key was refused with {code!r}: {message!r}"
    )

    stored = _bodies(sqs, bad_url, 1)
    assert stored == set(), f"the refused send left messages on the queue: {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
