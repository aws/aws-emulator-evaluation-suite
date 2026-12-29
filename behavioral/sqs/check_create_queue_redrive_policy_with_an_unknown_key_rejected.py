"""create-queue-redrive-policy-with-an-unknown-key-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-redrive-policy-with-an-unknown-key-rejected"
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


def _delete_by_name(sqs, name: str) -> None:
    sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=name)["QueueUrl"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateQueue refuses a RedrivePolicy carrying a key beyond deadLetterTargetArn and
    maxReceiveCount and creates no queue; the same policy without that key is stored as sent.
    """
    sqs = ctx.client("sqs")
    dlq_name = ctx.unique_name("sim2real-behav-rpkdlq-")
    dlq_url = sqs.create_queue(QueueName=dlq_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=dlq_url: sqs.delete_queue(QueueUrl=u), *_GONE))
    _url_of(ctx, dlq_url, dlq_name)
    dlq_arn = _arn_of(
        ctx,
        sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])["Attributes"][
            "QueueArn"
        ],
        dlq_name,
    )

    source = ctx.unique_name("sim2real-behav-rpksrc-")
    # Registered first so an unexpected acceptance of the refused create is still removed.
    ctx.on_cleanup(_teardown(lambda n=source: _delete_by_name(sqs, n), *_GONE))

    extra = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 3, "retryLimit": 3})
    got = _refusal(
        lambda: sqs.create_queue(
            QueueName=source, Attributes={"RedrivePolicy": extra}, tags={"sim2real": CHECK}
        )
    )
    expected = (
        "InvalidParameterValue",
        f"Value {extra} for parameter RedrivePolicy is invalid. Reason: Only following "
        "attributes are supported: [maxReceiveCount, deadLetterTargetArn].",
    )
    assert got == expected, f"a RedrivePolicy with an unknown key gave {got!r}, expected {expected!r}"

    absent = _refusal(lambda: sqs.get_queue_url(QueueName=source))
    assert absent == ("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist."), (
        f"after the refused create, GetQueueUrl gave {absent!r} instead of the not-found refusal"
    )

    plain = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 3})
    src_url = _url_of(
        ctx,
        sqs.create_queue(
            QueueName=source, Attributes={"RedrivePolicy": plain}, tags={"sim2real": CHECK}
        )["QueueUrl"],
        source,
    )
    stored = json.loads(
        sqs.get_queue_attributes(QueueUrl=src_url, AttributeNames=["RedrivePolicy"])[
            "Attributes"
        ]["RedrivePolicy"]
    )
    assert stored.get("deadLetterTargetArn") == dlq_arn, (
        "the stored RedrivePolicy names a dead-letter target other than the queue it was given"
    )
    assert int(stored.get("maxReceiveCount")) == 3, (
        f"the stored maxReceiveCount is {stored.get('maxReceiveCount')!r}, expected 3"
    )
    assert set(stored) == {"deadLetterTargetArn", "maxReceiveCount"}, (
        f"the stored RedrivePolicy carries keys {sorted(stored)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
