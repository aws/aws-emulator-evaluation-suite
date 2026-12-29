"""send-message-after-rekeying-to-an-rsa-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-after-rekeying-to-an-rsa-key-rejected"
GROUP = "sse-kms"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_REFUSED = "KMS.InvalidKeyUsageException"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion at the shortest window; an already-pending key is confirmed."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _remove_queue(sqs, url: str, name: str) -> None:
    """Delete the queue and wait until its name stops resolving, so the keys outlive it."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    pause = 2.0
    for _ in range(10):
        try:
            sqs.get_queue_url(QueueName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"queue {name!r} still resolves after DeleteQueue")


def _own_key(ctx, kms, spec: str) -> str:
    meta = kms.create_key(
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Description="sim2real-sqs-rekey",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: _retire_key(kms, k))
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", meta["Arn"]
    ), f"CreateKey answered ARN {meta['Arn']!r}"
    return meta["Arn"]


def _key_attr_settles(sqs, url: str, want: str) -> dict:
    """Read the queue's key attribute until it shows ``want``; attribute changes propagate."""
    attrs: dict = {}
    for _ in range(25):
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["KmsMasterKeyId"])["Attributes"]
        if attrs.get("KmsMasterKeyId") == want:
            return attrs
        time.sleep(2.0)
    return attrs


def _bodies(sqs, url: str) -> set[str]:
    page = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    return {m["Body"] for m in page.get("Messages", [])}


def _await_bodies(sqs, url: str, want: set[str], budget_s: float) -> tuple[float, set[str]]:
    """Seconds until every body in ``want`` was received, and everything received meanwhile."""
    began = time.monotonic()
    seen: set[str] = set()
    while True:
        seen |= _bodies(sqs, url)
        if want <= seen:
            return time.monotonic() - began, seen
        if time.monotonic() - began > budget_s:
            raise AssertionError(f"received {sorted(seen)!r}, still missing {sorted(want - seen)!r}")
        time.sleep(1.0)


def _send_until_refused(sqs, url: str, tag: str) -> tuple[str, dict]:
    """Send numbered bodies until one is refused with the re-key in effect.

    A key change reaches senders asynchronously, so sends before it lands are accepted; the
    numbering tells those apart from the refused one. Returns the refused body and its error.
    """
    pause = 2.0
    for n in range(10):
        body = f"{tag}-{n}"
        try:
            sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _REFUSED:
                raise
            return body, exc.response["Error"]
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("no send was refused within 10 attempts")


def _resend_until_accepted(sqs, url: str, body: str) -> dict:
    """Repeat the identical send until the restored key reaches senders and it is accepted."""
    pause = 2.0
    for _ in range(10):
        try:
            return sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _REFUSED:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"the send of {body!r} was still refused after the symmetric key was restored")


def _counts_settle(sqs, url: str, want: dict) -> dict:
    """Read the queue's message counters until they show ``want``; the counters are approximate."""
    counts: dict = {}
    for _ in range(25):
        counts = sqs.get_queue_attributes(
            QueueUrl=url,
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        if counts == want:
            return counts
        time.sleep(2.0)
    return counts


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Re-keying a live queue to an RSA encryption key makes SendMessage fail with
    KMS.InvalidKeyUsageException; the refused body is never stored, a send accepted before the
    change is still delivered, and once a symmetric key is restored the identical send lands.
    """
    sqs = ctx.client("sqs")
    kms = ctx.client("kms")

    symmetric_arn = _own_key(ctx, kms, "SYMMETRIC_DEFAULT")
    rsa_arn = _own_key(ctx, kms, "RSA_2048")

    name = ctx.unique_name("sim2real-rekey-q-")
    # Received messages stay in flight for the whole check, so the counters below are exact.
    url = sqs.create_queue(
        QueueName=name, Attributes={"VisibilityTimeout": "600"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url, n=name: _remove_queue(sqs, u, n))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue answered URL {url!r} for {name!r}"
    )

    # Positive control: before the re-key the queue accepts and delivers.
    sqs.send_message(QueueUrl=url, MessageBody="before-rekey")
    latency, early = _await_bodies(sqs, url, {"before-rekey"}, 60.0)
    assert early == {"before-rekey"}, f"the control receive returned {sorted(early)!r}"

    # Accepted under the old key and left unread until after the refusal.
    held = sqs.send_message(QueueUrl=url, MessageBody="held-over")
    assert re.fullmatch(_UUID, held.get("MessageId", "")), f"MessageId was {held.get('MessageId')!r}"

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"KmsMasterKeyId": rsa_arn})
    keyed = _key_attr_settles(sqs, url, rsa_arn)
    assert keyed.get("KmsMasterKeyId") == rsa_arn, f"the re-keyed queue reports {keyed!r}"

    refused_body, error = _send_until_refused(sqs, url, "under-rsa")
    message = error.get("Message", "")
    head = (
        "You cannot generate a data key with an asymmetric CMK (Service: AWSKMS; Status Code: 400; "
        "Error Code: InvalidKeyUsageException; Request ID: "
    )
    tail = "; Proxy: null)"
    assert error["Code"] == _REFUSED, f"the send was refused with {error!r}"
    assert message.startswith(head) and message.endswith(tail), (
        f"the {_REFUSED} message was {message!r}, expected {head!r}<id>{tail!r}"
    )
    assert re.fullmatch(_UUID, message[len(head):-len(tail)]), (
        f"the KMS request id in the message was {message[len(head):-len(tail)]!r}"
    )

    # Fresh receives after the refusal: every send accepted before the change arrives, the
    # refused one never does.
    accepted = {"held-over"} | {f"under-rsa-{n}" for n in range(int(refused_body.rsplit("-", 1)[1]))}
    window = max(10.0, 3 * latency)
    stop = time.monotonic() + window
    seen: set[str] = set()
    while time.monotonic() < stop:
        seen |= _bodies(sqs, url)
    assert refused_body not in seen, f"the refused body {refused_body!r} was delivered: {sorted(seen)!r}"
    assert seen == accepted, f"after the refusal the queue delivered {sorted(seen)!r}, expected {sorted(accepted)!r}"

    # Independent observable: nothing is waiting, and only the accepted sends are in flight.
    want = {
        "ApproximateNumberOfMessages": "0",
        "ApproximateNumberOfMessagesNotVisible": str(1 + len(accepted)),
    }
    counts = _counts_settle(sqs, url, want)
    assert counts == want, f"after the refusal the queue counters were {counts!r}, expected {want!r}"

    # Restore: with a symmetric key the identical refused send lands.
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"KmsMasterKeyId": symmetric_arn})
    answer = _resend_until_accepted(sqs, url, refused_body)
    assert re.fullmatch(_UUID, answer.get("MessageId", "")), f"MessageId was {answer.get('MessageId')!r}"
    _, later = _await_bodies(sqs, url, {refused_body}, 60.0)
    assert later == {refused_body}, f"after the restore the queue delivered {sorted(later)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
