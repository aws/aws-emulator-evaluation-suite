"""receive-denied-by-queue-policy-neither-hides-nor-counts-the-message-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receive-denied-by-queue-policy-neither-hides-nor-counts-the-message-rejected"
GROUP = "access-policy"
SERVICES = ["sqs"]

_TAGS = {"sim2real": CHECK}
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _url_ok(ctx, url, name: str) -> str:
    """``url`` when it is the queue URL AWS documents for ``name`` in this account; raise otherwise."""
    assert isinstance(url, str) and re.fullmatch(
        rf"https?://[^/\s]+/{ctx.account}/{re.escape(name)}", url), (
        f"the queue URL for {name!r} has an unexpected form {url!r}")
    return url


def _arn_ok(ctx, arn, name: str) -> str:
    """``arn`` when it is the QueueArn of ``name`` in this run's Region and account; raise otherwise."""
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"the QueueArn for {name!r} has an unexpected form {arn!r}")
    return arn


def _id_ok(mid) -> str:
    """``mid`` when it is a MessageId: a non-empty token of at most 100 characters."""
    assert isinstance(mid, str) and re.fullmatch(r"[0-9A-Za-z-]{1,100}", mid), (
        f"unexpected MessageId {mid!r}")
    return mid


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _counts(sqs, url) -> tuple[int, int]:
    got = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return int(got["ApproximateNumberOfMessages"]), int(got["ApproximateNumberOfMessagesNotVisible"])


def _until(ctx, what: str, probe, cap_s: float = 90.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` when time runs out."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline, pause = time.monotonic() + cap, 1.0
    while True:
        out = probe()
        if out:
            return out
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {cap:.0f}s waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue policy's explicit Deny on ReceiveMessage overrides the caller's own allow: the refused
    receives leave the message visible and uncounted, sends still work, and once the Deny is removed
    the first delivery reports ApproximateReceiveCount 1.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    sqs = ctx.client("sqs")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    name = ctx.unique_name("sim2real-behav-rcvdeny-")
    url = sqs.create_queue(QueueName=name, Attributes={"VisibilityTimeout": "300"},
                           tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    _url_ok(ctx, url, name)
    arn = _arn_ok(ctx, sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"], name)

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoConsumers",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sqs:ReceiveMessage",
            "Resource": arn,
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    def _denied_on_empty_queue():
        try:
            sqs.receive_message(QueueUrl=url, WaitTimeSeconds=0)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDenied":
                return True
            raise
        return False

    # The Deny takes effect after the policy write; probing an empty queue consumes nothing.
    _until(ctx, "the Deny on ReceiveMessage to take effect", _denied_on_empty_queue)

    body = f"held-back:{name}"
    sent_id = _id_ok(sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"])

    want = (
        "AccessDenied",
        f"User: {caller} is not authorized to perform: sqs:receivemessage on resource: {arn} "
        "with an explicit deny in a resource-based policy",
    )
    for _ in range(3):
        got = _refusal(lambda: sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
            MessageSystemAttributeNames=["ApproximateReceiveCount"]))
        assert got == want, f"a denied ReceiveMessage answered {got!r}, expected {want!r}"

    counts = _until(ctx, "the sent message to be counted visible",
                    lambda: (lambda c: c if c[0] == 1 else None)(_counts(sqs, url)))
    assert counts == (1, 0), (
        f"after denied receives the queue reports (visible, in flight) {counts!r}, expected (1, 0)"
    )

    other = _id_ok(sqs.send_message(QueueUrl=url, MessageBody=f"still-sendable:{name}")["MessageId"])
    assert other != sent_id, f"a second send reused MessageId {other!r}"

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": ""})

    seen: dict[str, dict] = {}

    def _receive_both():
        try:
            msgs = sqs.receive_message(
                QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                MessageSystemAttributeNames=["ApproximateReceiveCount"],
            ).get("Messages", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDenied":
                return False  # the removed Deny has not reached every reader yet
            raise
        for m in msgs:
            seen.setdefault(m["MessageId"], m)
        return {sent_id, other} <= set(seen)

    _until(ctx, "both messages to be received once the Deny is removed", _receive_both)
    first = seen[sent_id]
    assert first["Body"] == body, f"the held-back message came back as {first['Body']!r}"
    assert first["Attributes"]["ApproximateReceiveCount"] == "1", (
        f"the first delivery after the denied receives reports ApproximateReceiveCount "
        f"{first['Attributes']['ApproximateReceiveCount']!r}, expected '1'"
    )
    for m in seen.values():
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
