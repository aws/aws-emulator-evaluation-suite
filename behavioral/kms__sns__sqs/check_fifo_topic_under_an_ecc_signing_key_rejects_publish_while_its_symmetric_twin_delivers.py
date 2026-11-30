"""fifo-topic-under-an-ecc-signing-key-rejects-publish-while-its-symmetric-twin-delivers."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-under-an-ecc-signing-key-rejects-publish-while-its-symmetric-twin-delivers"
GROUP = "encryption"
SERVICES = ["kms", "sns", "sqs"]

_MASK = re.compile(r"Request ID: [0-9a-fA-F-]+;")
_KMS_TAGS = [{"TagKey": "sim2real", "TagValue": CHECK}]
_SNS_TAGS = [{"Key": "sim2real", "Value": CHECK}]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` from the ClientError ``fn`` raises, request id masked; success raises."""
    try:
        out = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code"), _MASK.sub("Request ID: <id>;", e.get("Message") or "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_topic(sns, arn: str, budget_s: float) -> None:
    """DeleteTopic, then poll until the topic is not found, so its key can be retired after."""
    try:
        sns.delete_topic(TopicArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFound":
            raise
    give_up = time.monotonic() + budget_s
    while True:
        try:
            sns.get_topic_attributes(TopicArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFound":
                return
            raise
        if time.monotonic() > give_up:
            raise AssertionError(f"topic still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _drain(sqs, url: str) -> list:
    """One receive; the bodies of what arrived, each deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO topic encrypted under an ECC signing key refuses Publish and its queue gets nothing,
    while an identical FIFO topic under a symmetric encryption key delivers to the same queue.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-server-side-encryption.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/symmetric-asymmetric.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    ecc = kms.create_key(
        KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY",
        Description=ctx.unique_name("sim2real-xsvc-eccsign-"), Tags=_KMS_TAGS,
    )["KeyMetadata"]
    _on_cleanup(ctx, lambda k=ecc["KeyId"]: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7))
    sym = kms.create_key(
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Description=ctx.unique_name("sim2real-xsvc-twin-"), Tags=_KMS_TAGS,
    )["KeyMetadata"]
    _on_cleanup(ctx, lambda k=sym["KeyId"]: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-eccq-") + ".fifo",
        Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    _on_cleanup(ctx, _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    fifo = {"FifoTopic": "true", "ContentBasedDeduplication": "true"}
    signed = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-ecct-") + ".fifo",
        Attributes={**fifo, "KmsMasterKeyId": ecc["Arn"]}, Tags=_SNS_TAGS,
    )["TopicArn"]
    _on_cleanup(ctx, lambda t=signed: _drop_topic(sns, t, max(10.0, min(90.0, (ctx.time_left() or 90.0) - 20))))
    twin = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-twint-") + ".fifo",
        Attributes={**fifo, "KmsMasterKeyId": sym["Arn"]}, Tags=_SNS_TAGS,
    )["TopicArn"]
    _on_cleanup(ctx, lambda t=twin: _drop_topic(sns, t, max(10.0, min(90.0, (ctx.time_left() or 90.0) - 20))))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": qarn,
            "Condition": {"ArnEquals": {"aws:SourceArn": [signed, twin]}},
        }],
    })})
    for topic in (signed, twin):
        sub = sns.subscribe(
            TopicArn=topic, Protocol="sqs", Endpoint=qarn,
            Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
        )["SubscriptionArn"]
        _on_cleanup(ctx, _teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    refused_body = ctx.unique_name("ecc-signing-")
    got = _refused(lambda: sns.publish(TopicArn=signed, Message=refused_body, MessageGroupId="g1"))
    want = (
        "ParameterValueInvalid",
        f"{ecc['Arn']} key usage is SIGN_VERIFY which is not valid for GenerateDataKey. "
        "(Service: AWSKMS; Status Code: 400; Error Code: InvalidKeyUsageException; "
        "Request ID: <id>; Proxy: null)",
    )
    assert got == want, f"Publish on the FIFO topic under ECC_NIST_P256: expected {want!r}, got {got!r}"

    twin_body = ctx.unique_name("twin-symmetric-")
    out = sns.publish(TopicArn=twin, Message=twin_body, MessageGroupId="g1")
    assert out.get("MessageId") and out.get("SequenceNumber"), (
        f"Publish on the symmetric FIFO twin should return a MessageId and SequenceNumber, got {out!r}"
    )

    seen: list = []
    t0 = time.monotonic()
    budget = max(15.0, min(120.0, (ctx.time_left() or 120.0) - 90))
    while twin_body not in seen:
        seen.extend(_drain(sqs, url))
        if time.monotonic() - t0 > budget:
            raise AssertionError(f"the twin's message never reached the FIFO queue in {budget:.0f}s; got {seen!r}")
    latency = time.monotonic() - t0

    stop = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < stop:
        seen.extend(_drain(sqs, url))
    assert refused_body not in seen, f"the refused message reached the queue anyway: {seen!r}"
    assert set(seen) == {twin_body}, f"the FIFO queue should hold only the twin's message, got {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
