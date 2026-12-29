"""create-topic-omitting-content-based-deduplication-returns-the-existing-fifo-topic-unchanged."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-omitting-content-based-deduplication-returns-the-existing-fifo-topic-unchanged"
GROUP = "fifo"
SERVICES = ["sns"]


def _gone_ok(undo):
    """Cleanup that treats only a missing topic as already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFound":
                raise

    return _do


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A repeated CreateTopic that leaves ContentBasedDeduplication out is compared only on what it
    names: it returns the existing FIFO topic, which keeps deduplicating id-less publishes by body.
    """
    sns = ctx.client("sns")
    label = [{"Key": "sim2real", "Value": CHECK}]
    name = ctx.unique_name("sim2real-cbd-omit-") + ".fifo"
    arn = sns.create_topic(
        Name=name, Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"}, Tags=label,
    )["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: sns.delete_topic(TopicArn=a)))
    _topic_arn(ctx, arn, name)

    again = sns.create_topic(Name=name, Attributes={"FifoTopic": "true"}, Tags=label)["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda a=again: sns.delete_topic(TopicArn=a)))
    assert again == arn, f"CreateTopic without the attribute returned {again!r}, expected {arn!r}"

    attrs = sns.get_topic_attributes(TopicArn=arn)["Attributes"]
    assert attrs.get("ContentBasedDeduplication") == "true", (
        f"the repeated CreateTopic reset ContentBasedDeduplication to {attrs.get('ContentBasedDeduplication')!r}"
    )
    assert attrs.get("FifoTopic") == "true", f"the topic reads FifoTopic={attrs.get('FifoTopic')!r}"

    body = f"kept-{name}"
    first = sns.publish(TopicArn=arn, Message=body, MessageGroupId="grp-o")
    assert first.get("SequenceNumber"), f"an id-less publish was not sequenced: {first!r}"
    repeat = sns.publish(TopicArn=arn, Message=body, MessageGroupId="grp-o")
    assert _message_id(repeat) == _message_id(first), (
        f"a repeat of the same body got MessageId {repeat['MessageId']!r}, not the first {first['MessageId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
