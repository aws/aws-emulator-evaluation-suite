"""fifo-content-based-deduplication-toggle-gates-publishes-without-a-deduplication-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-content-based-deduplication-toggle-gates-publishes-without-a-deduplication-id"
GROUP = "fifo"
SERVICES = ["sns"]

_NEEDS_ID = (
    "InvalidParameter",
    "Invalid parameter: The topic should either have ContentBasedDeduplication enabled "
    "or MessageDeduplicationId provided explicitly",
)


def _gone_ok(undo):
    """Cleanup that treats only a missing topic as already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFound":
                raise

    return _do


def _refused(call):
    """(code, message) of the refusal ``call`` raises; a success fails the check outright."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _outcome(call):
    """('ok', response) or ('refused', (code, message)) for one publish."""
    try:
        return "ok", call()
    except ClientError as exc:
        return "refused", (exc.response["Error"]["Code"], exc.response["Error"]["Message"])


def _until(ctx, call, want: str, what: str):
    """Repeat one publish until its outcome is ``want``; an attribute change may take a moment
    to reach the publish path. Only the documented missing-id refusal is waited through."""
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + budget
    delay = 0.5
    for _ in range(10):
        kind, value = _outcome(call)
        if kind == want:
            return value
        if kind == "refused" and value != _NEEDS_ID:
            raise AssertionError(f"{what}: publish refused with {value!r}")
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 2.0)
    raise AssertionError(f"{what}: the publish never reached {want!r}; last answer {value!r}")


def _topic_arn(ctx, arn, name: str) -> str:
    """Assert ``arn`` is the SNS topic ARN for ``name`` in this account and Region; return its partition."""
    m = re.fullmatch(rf"arn:(aws[a-z-]*):sns:{re.escape(ctx.region)}:{re.escape(str(ctx.account))}:{re.escape(name)}", str(arn))
    assert m, f"TopicArn {arn!r} is not the SNS ARN of topic {name!r} in {ctx.region}"
    return m.group(1)


def _message_id(sent) -> str:
    """Assert a publish answer carries a UUID-shaped MessageId and return it."""
    mid = sent.get("MessageId")
    assert isinstance(mid, str) and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", mid), (
        f"the publish answered MessageId {mid!r}, not a UUID"
    )
    return mid


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Turning ContentBasedDeduplication on for a live FIFO topic lets a Publish without
    MessageDeduplicationId through and collapses a repeat of its body; turning it off refuses it again.
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-cbd-flip-") + ".fifo"
    arn = sns.create_topic(
        Name=name,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "false"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: sns.delete_topic(TopicArn=a)))
    _topic_arn(ctx, arn, name)
    group = "grp-a"
    body = f"order-{name}"

    def idless(text):
        return lambda: sns.publish(TopicArn=arn, Message=text, MessageGroupId=group)

    before = _refused(idless(body))
    assert before == _NEEDS_ID, f"with deduplication off an id-less publish gave {before!r}"

    sns.set_topic_attributes(TopicArn=arn, AttributeName="ContentBasedDeduplication", AttributeValue="true")
    first = _until(ctx, idless(body), "ok", "after turning content deduplication on")
    assert first.get("SequenceNumber"), f"an accepted FIFO publish carried no SequenceNumber: {first!r}"
    repeat = _until(ctx, idless(body), "ok", "repeating the same body")
    assert _message_id(repeat) == _message_id(first), (
        f"a repeat of the same body got MessageId {repeat['MessageId']!r}, not the first {first['MessageId']!r}"
    )
    other = _until(ctx, idless(body + "-2"), "ok", "publishing a different body")
    assert _message_id(other) != first["MessageId"], "a different body was collapsed into the first message"

    sns.set_topic_attributes(TopicArn=arn, AttributeName="ContentBasedDeduplication", AttributeValue="false")
    after = _until(ctx, idless(body + "-3"), "refused", "after turning content deduplication off")
    assert after == _NEEDS_ID, f"with deduplication off again an id-less publish gave {after!r}"
    explicit = sns.publish(
        TopicArn=arn, Message=body + "-3", MessageGroupId=group, MessageDeduplicationId="explicit-3",
    )
    assert explicit.get("SequenceNumber"), f"a publish with an explicit id was not sequenced: {explicit!r}"
    stored = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get("ContentBasedDeduplication")
    assert stored == "false", f"the topic reads ContentBasedDeduplication={stored!r} after turning it off"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
