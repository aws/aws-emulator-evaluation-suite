"""self-redrive-unlisted-in-the-queues-own-redrive-allow-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "self-redrive-unlisted-in-the-queues-own-redrive-allow-policy-rejected"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_MAX_RECEIVES = 2


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _queue(ctx, sqs, prefix: str, attrs: dict | None = None) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), Attributes=attrs or {},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    return url, arn


def _allow(arns: list[str]) -> str:
    return json.dumps({"redrivePermission": "byQueue", "sourceQueueArns": arns})


def _redrive(sqs, url: str):
    raw = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["RedrivePolicy"]).get(
        "Attributes", {}).get("RedrivePolicy")
    return json.loads(raw) if raw else None


def _sources(sqs, url: str) -> set[str]:
    found = set()
    for page in sqs.get_paginator("list_dead_letter_source_queues").paginate(QueueUrl=url):
        found.update(page.get("queueUrls", []))
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A queue naming itself as its dead-letter queue is held to its own byQueue redrive allow
    policy: refused while the policy omits it, accepted once the policy lists it, after which the
    queue lists both the peer and itself as its dead-letter sources.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    """
    sqs = ctx.client("sqs")
    peer_url, peer_arn = _queue(ctx, sqs, "sim2real-selfallow-peer-")
    url, arn = _queue(ctx, sqs, "sim2real-selfallow-dlq-",
                      {"RedriveAllowPolicy": _allow([peer_arn])})

    to_dlq = {"deadLetterTargetArn": arn, "maxReceiveCount": _MAX_RECEIVES}
    sqs.set_queue_attributes(QueueUrl=peer_url, Attributes={"RedrivePolicy": json.dumps(to_dlq)})
    assert _redrive(sqs, peer_url) == to_dlq, (
        f"the listed peer's redrive policy read back as {_redrive(sqs, peer_url)!r}"
    )

    def _self_redrive():
        return sqs.set_queue_attributes(QueueUrl=url,
                                        Attributes={"RedrivePolicy": json.dumps(to_dlq)})

    code, msg = _refusal(_self_redrive)
    assert code == "InvalidParameterValue", f"unlisted self redrive refused with {code!r}"
    head = f"Value RedrivePolicy(maxReceiveCount={_MAX_RECEIVES}, deadLetterTargetArn="
    tail = (
        ") for parameter RedrivePolicy is invalid. Reason: The value for the dead-letter queue's "
        "RedriveAllowPolicy attribute prevents you from completing this request."
    )
    assert msg.startswith(head) and msg.endswith(tail), (
        f"unlisted self redrive refused with message {msg!r}"
    )
    assert _redrive(sqs, url) is None, (
        f"the refused self redrive left a policy behind: {_redrive(sqs, url)!r}"
    )

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"RedriveAllowPolicy": _allow(
        [peer_arn, arn])})
    _self_redrive()
    assert _redrive(sqs, url) == to_dlq, (
        f"the self redrive accepted once listed read back as {_redrive(sqs, url)!r}"
    )

    want_sources = {peer_url, url}
    # A newly set redrive policy can take tens of seconds to show in the source listing.
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(150, max(left - 30, 5))
    while (got := _sources(sqs, url)) != want_sources and time.monotonic() < deadline:
        time.sleep(2)
    assert got == want_sources, (
        f"dead-letter sources listed {len(got)} queue(s); peer listed {peer_url in got}, "
        f"self listed {url in got}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
