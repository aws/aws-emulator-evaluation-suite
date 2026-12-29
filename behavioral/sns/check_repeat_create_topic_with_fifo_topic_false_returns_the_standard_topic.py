"""repeat-create-topic-with-fifo-topic-false-returns-the-standard-topic."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeat-create-topic-with-fifo-topic-false-returns-the-standard-topic"
GROUP = "idempotency"
SERVICES = ["sns"]


def _undo(fn, *gone_codes: str):
    """Cleanup that runs ``fn``; only the resource's own not-found codes count as already gone."""

    def _go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return _go


def _own_topics(sns, prefix: str) -> set[str]:
    """Every listed topic ARN whose name starts with ``prefix``, paging to the end."""
    found: set[str] = set()
    for page in sns.get_paginator("list_topics").paginate():
        for t in page["Topics"]:
            if t["TopicArn"].rsplit(":", 1)[-1].startswith(prefix):
                found.add(t["TopicArn"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A repeat CreateTopic naming FifoTopic "false" for a topic made without attributes, and one
    omitting it for a topic made with it, return the same standard topic and add no other.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html
    """
    sns = ctx.client("sns")
    prefix = ctx.unique_name("sim2real-sns-repeatfalse-")
    plain, explicit = prefix + "-plain", prefix + "-explicit"

    plain_arn = sns.create_topic(Name=plain, Tags=[{"Key": "sim2real", "Value": "repeat"}])["TopicArn"]
    ctx.on_cleanup(_undo(lambda a=plain_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    explicit_arn = sns.create_topic(Name=explicit, Attributes={"FifoTopic": "false"},
                                    Tags=[{"Key": "sim2real", "Value": "repeat"}])["TopicArn"]
    ctx.on_cleanup(_undo(lambda a=explicit_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    for name, arn in ((plain, plain_arn), (explicit, explicit_arn)):
        assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
                            arn), f"TopicArn {arn!r} does not name the topic {name!r}"

    again_plain = sns.create_topic(Name=plain, Attributes={"FifoTopic": "false"})["TopicArn"]
    assert again_plain == plain_arn, (
        f"repeating CreateTopic with FifoTopic=false returned {again_plain!r}, not the existing topic")
    again_explicit = sns.create_topic(Name=explicit)["TopicArn"]
    assert again_explicit == explicit_arn, (
        f"repeating CreateTopic without attributes returned {again_explicit!r}, not the existing topic")

    # ListTopics may show a new topic late: poll until both appear, then compare once.
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        listed = _own_topics(sns, prefix)
        if {plain_arn, explicit_arn} <= listed or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert listed == {plain_arn, explicit_arn}, (
        f"expected only the two topics under the prefix, ListTopics shows {len(listed)}")

    for arn in (plain_arn, explicit_arn):
        attrs = sns.get_topic_attributes(TopicArn=arn)["Attributes"]
        assert attrs.get("FifoTopic") is None, (
            f"a standard topic reported FifoTopic={attrs.get('FifoTopic')!r}; expected it absent")
        assert attrs["TopicArn"] == arn, f"GetTopicAttributes named {attrs['TopicArn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
