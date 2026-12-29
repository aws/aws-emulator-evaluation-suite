"""set-queue-attributes-redrive-policy-with-an-unknown-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-queue-attributes-redrive-policy-with-an-unknown-key-rejected"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _until_count(ctx, sqs, url: str, count: int) -> dict:
    """Poll the stored policy until its maxReceiveCount reads ``count``; attribute changes propagate."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(90.0, left - 60.0))
    while True:
        policy = _redrive(sqs, url)
        if int(policy["maxReceiveCount"]) == count:
            return policy
        if time.monotonic() > deadline:
            raise AssertionError(f"maxReceiveCount never read {count}; last policy {policy!r}")
        time.sleep(2)


def _url_of(ctx, url, name: str) -> str:
    """``url`` after asserting it is the queue URL AWS documents for ``name`` in this account."""
    assert isinstance(url, str) and re.fullmatch(
        rf"https?://[^/]+/{re.escape(ctx.account)}/{re.escape(name)}", url
    ), f"the queue URL for {name!r} is {url!r}"
    return url


def _arn_of(ctx, arn, name: str) -> str:
    """``arn`` after asserting it is the queue ARN for ``name`` in this Region and account."""
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{re.escape(name)}", arn
    ), f"the QueueArn for {name!r} is {arn!r}"
    return arn


def _redrive(sqs, url: str) -> dict:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["RedrivePolicy"])["Attributes"]
    return json.loads(attrs["RedrivePolicy"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetQueueAttributes refuses a RedrivePolicy with a key beyond deadLetterTargetArn and
    maxReceiveCount and keeps the queue's prior policy; the same update without it applies.
    """
    sqs = ctx.client("sqs")
    target_name = ctx.unique_name("sim2real-behav-sqakdlq-")
    target_url = sqs.create_queue(QueueName=target_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=target_url: sqs.delete_queue(QueueUrl=u), *_GONE))
    _url_of(ctx, target_url, target_name)
    target_arn = _arn_of(
        ctx,
        sqs.get_queue_attributes(QueueUrl=target_url, AttributeNames=["QueueArn"])["Attributes"][
            "QueueArn"
        ],
        target_name,
    )

    prior = json.dumps({"deadLetterTargetArn": target_arn, "maxReceiveCount": 5})
    src_name = ctx.unique_name("sim2real-behav-sqaksrc-")
    src_url = sqs.create_queue(
        QueueName=src_name, Attributes={"RedrivePolicy": prior}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=src_url: sqs.delete_queue(QueueUrl=u), *_GONE))
    _url_of(ctx, src_url, src_name)
    before = _redrive(sqs, src_url)
    assert int(before["maxReceiveCount"]) == 5, f"the initial policy reads back as {before!r}"

    widened = json.dumps(
        {"deadLetterTargetArn": target_arn, "maxReceiveCount": 2, "redriveDelaySeconds": 30}
    )
    got = _refusal(
        lambda: sqs.set_queue_attributes(QueueUrl=src_url, Attributes={"RedrivePolicy": widened})
    )
    expected = (
        "InvalidParameterValue",
        f"Value {widened} for parameter RedrivePolicy is invalid. Reason: Only following "
        "attributes are supported: [maxReceiveCount, deadLetterTargetArn].",
    )
    assert got == expected, f"an update with an unknown key gave {got!r}, expected {expected!r}"

    kept = _redrive(sqs, src_url)
    assert kept == before, f"the refused update changed the stored policy from {before!r} to {kept!r}"

    narrowed = json.dumps({"deadLetterTargetArn": target_arn, "maxReceiveCount": 2})
    sqs.set_queue_attributes(QueueUrl=src_url, Attributes={"RedrivePolicy": narrowed})
    after = _until_count(ctx, sqs, src_url, 2)
    assert after.get("deadLetterTargetArn") == target_arn, (
        "the accepted update names a dead-letter target other than the queue it was given"
    )
    # Read after the accepted update has propagated: the refused key never reached the policy.
    assert set(after) == {"deadLetterTargetArn", "maxReceiveCount"}, (
        f"the stored RedrivePolicy carries keys {sorted(after)!r} after the refused update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
