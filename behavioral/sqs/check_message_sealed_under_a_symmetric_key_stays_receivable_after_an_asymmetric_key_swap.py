"""message-sealed-under-a-symmetric-key-stays-receivable-after-an-asymmetric-key-swap."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-sealed-under-a-symmetric-key-stays-receivable-after-an-asymmetric-key-swap"
GROUP = "server-side-encryption"
SERVICES = ["sqs"]

_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_BAD_USAGE = "KMS.InvalidKeyUsageException"
_BODY = "ledger-entry: credit 42 to account-a"
# The relayed KMS refusal; only the inner KMS request id between these two parts varies.
_REFUSAL_HEAD = (
    "You cannot generate a data key with an asymmetric CMK (Service: AWSKMS; Status Code: 400; "
    "Error Code: InvalidKeyUsageException; Request ID: "
)
_REFUSAL_TAIL = "; Proxy: null)"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _tolerating(fn, *absent_codes):
    """Run ``fn`` as a cleanup; only the named not-found codes are swallowed."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _delete_and_confirm(sqs, url):
    """Delete the queue, then poll GetQueueUrl until SQS reports it gone."""
    qname = url.rsplit("/", 1)[-1]
    sqs.delete_queue(QueueUrl=url)
    for n in range(10):
        try:
            sqs.get_queue_url(QueueName=qname)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NO_QUEUE:
                return
            raise
        time.sleep(min(2 ** n, 10))
    raise AssertionError(f"queue {qname} was still resolvable after DeleteQueue")


def _new_key(kms, ctx, purpose, **spec):
    meta = kms.create_key(
        Description=f"sim2real {purpose}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}], **spec
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7))
    want_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{meta['KeyId']}"
    assert _UUID.match(meta["KeyId"]) and meta["Arn"] == want_arn, (
        f"CreateKey returned KeyId {meta['KeyId']!r} and Arn {meta['Arn']!r}, not a KMS key ARN of this account"
    )
    return meta


def _wait_for_unusable_key(sqs, url, stray):
    """Probe-send until SQS answers with the invalid-key-usage refusal; accepted probe ids are kept."""
    for n in range(10):
        try:
            stray.add(sqs.send_message(QueueUrl=url, MessageBody="key-switch-probe")["MessageId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _BAD_USAGE:
                raise
            err = exc.response["Error"]
            return err["Code"], err.get("Message") or ""
        # Sends reuse the old data key for up to the reuse period, and the swap must propagate.
        time.sleep(min(2 ** n, 16))
    raise AssertionError(f"SendMessage kept succeeding after the key swap ({len(stray)} accepted)")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A message stored under a queue's symmetric KMS key is still received intact after the
    queue's SSE key is swapped to an asymmetric key that new sends are refused under.
    """
    sqs = ctx.client("sqs")
    kms = ctx.client("kms")

    sealing = _new_key(kms, ctx, "symmetric key that seals one message")
    unusable = _new_key(kms, ctx, "asymmetric key queues cannot seal with",
                        KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-keyswap-"),
        # The shortest data key reuse period bounds how long sends keep the old key's data key.
        Attributes={"KmsMasterKeyId": sealing["Arn"], "KmsDataKeyReusePeriodSeconds": "60"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_tolerating(lambda u=url: _delete_and_confirm(sqs, u), _NO_QUEUE))

    sent = sqs.send_message(QueueUrl=url, MessageBody=_BODY)
    sealed_id = sent["MessageId"]
    assert _UUID.match(sealed_id or ""), f"SendMessage returned MessageId {sealed_id!r}, not a UUID"
    assert sent["MD5OfMessageBody"] == hashlib.md5(_BODY.encode()).hexdigest(), (
        f"send MD5 {sent['MD5OfMessageBody']!r} does not match the body sent"
    )

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"KmsMasterKeyId": unusable["Arn"]})
    stray = set()
    # The swap is in force: a new send under the asymmetric key is refused.
    refusal = _wait_for_unusable_key(sqs, url, stray)
    code, text = refusal
    assert (
        code == _BAD_USAGE
        and text.startswith(_REFUSAL_HEAD)
        and text.endswith(_REFUSAL_TAIL)
        and len(text) > len(_REFUSAL_HEAD) + len(_REFUSAL_TAIL)
    ), (
        f"a send after the swap was refused with {refusal!r}, "
        f"expected {_BAD_USAGE!r} and {_REFUSAL_HEAD!r}...{_REFUSAL_TAIL!r}"
    )

    received = {}
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 900.0) - 60.0))
    while sealed_id not in received:
        if time.monotonic() > deadline:
            raise AssertionError(f"the sealed message was never received; got {len(received)} other(s)")
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=120
        ).get("Messages", []):
            received[msg["MessageId"]] = msg

    sealed = received[sealed_id]
    assert sealed["Body"] == _BODY, f"the sealed message came back as {sealed['Body']!r}, not {_BODY!r}"
    assert sealed["MD5OfBody"] == hashlib.md5(_BODY.encode()).hexdigest(), (
        f"received MD5 {sealed['MD5OfBody']!r} does not match the original body"
    )
    assert set(received) <= stray | {sealed_id}, (
        f"received {len(set(received) - stray - {sealed_id})} message(s) that were never accepted"
    )

    # The handle from that receive deletes the message: made visible again first, it is still never
    # received after the delete. The queue's key reads as the swap set it.
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=sealed["ReceiptHandle"], VisibilityTimeout=0)
    sqs.delete_message(QueueUrl=url, ReceiptHandle=sealed["ReceiptHandle"])
    for _ in range(3):
        again = [
            m["MessageId"]
            for m in sqs.receive_message(
                QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=120
            ).get("Messages", [])
        ]
        assert sealed_id not in again, "the sealed message was received again after DeleteMessage"
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["KmsMasterKeyId"])["Attributes"]
    assert attrs.get("KmsMasterKeyId") == unusable["Arn"], f"queue key reads {attrs!r} after the swap"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
