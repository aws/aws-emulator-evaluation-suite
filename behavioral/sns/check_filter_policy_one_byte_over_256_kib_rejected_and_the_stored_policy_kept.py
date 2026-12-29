"""filter-policy-one-byte-over-256-kib-rejected-and-the-stored-policy-kept."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-policy-one-byte-over-256-kib-rejected-and-the-stored-policy-kept"
GROUP = "filter-policy"
SERVICES = ["sns"]

_LIMIT = 256 * 1024


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {str(result)[:200]!r}")


def _policy_of_size(size: int, wide: bool = False) -> str:
    """A one-key policy whose JSON text is exactly ``size`` UTF-8 bytes; ``wide`` fills it with
    a two-byte character, so it holds about half as many characters."""
    shell = json.dumps({"tier": [""]}, separators=(",", ":"))
    room = size - len(shell)
    fill = ("\u00e9" * (room // 2) + "p" * (room % 2)) if wide else "p" * room
    text = json.dumps({"tier": [fill]}, separators=(",", ":"), ensure_ascii=False)
    assert len(text.encode("utf-8")) == size, f"built a {len(text.encode('utf-8'))}-byte policy, wanted {size}"
    return text


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subscription filter policy may be 256 KiB of UTF-8: exactly 262144 bytes is stored, and
    262145 bytes is refused with InvalidParameter however few characters they encode, while the
    stored policy stays in place.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-fpsize-topic-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:sim2real-fpsize-topic-.+",
                        topic_arn), f"CreateTopic returned an ARN of an unexpected shape: {topic_arn.split(':')[:5]!r}"

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-fpsize-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:[0-9a-f-]{{36}}", sub), (
        f"an SQS subscription ARN must be the topic ARN plus a UUID, got shape {sub.split(':')[:5]!r}"
    )

    at_limit = _policy_of_size(_LIMIT)
    sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="FilterPolicy",
                                    AttributeValue=at_limit)
    # The new policy may take a moment to read back; poll until it does.
    start = time.monotonic()
    while True:
        stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get("FilterPolicy")
        if stored is not None and json.loads(stored) == json.loads(at_limit):
            break
        if time.monotonic() - start > 60:
            raise AssertionError(
                f"the {_LIMIT}-byte policy was not stored as sent; stored {len(stored or '')} characters"
            )
        time.sleep(2)

    over = _policy_of_size(_LIMIT + 1)
    got = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub, AttributeName="FilterPolicy", AttributeValue=over))
    want = ("InvalidParameter",
            f"Invalid parameter: FilterPolicy: must be at most {_LIMIT} bytes long in UTF-8 encoding")
    assert got == want, f"a {_LIMIT + 1}-byte policy: expected {want!r}, got {got!r}"

    # The bound is on bytes, not characters: this policy has far fewer than 262144 characters.
    wide = _policy_of_size(_LIMIT + 1, wide=True)
    assert len(wide) < _LIMIT // 2 + 64, f"the two-byte policy holds {len(wide)} characters"
    got_wide = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub, AttributeName="FilterPolicy", AttributeValue=wide))
    assert got_wide == want, (
        f"a {_LIMIT + 1}-byte policy of {len(wide)} characters: expected {want!r}, got {got_wide!r}"
    )

    kept = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get("FilterPolicy")
    assert kept is not None and json.loads(kept) == json.loads(at_limit), (
        f"the refused policy changed the stored one; it now holds {len(kept or '')} characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
