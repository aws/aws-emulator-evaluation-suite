"""recreating-a-fifo-topic-with-another-content-based-deduplication-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreating-a-fifo-topic-with-another-content-based-deduplication-rejected"
GROUP = "fifo-attributes"
SERVICES = ["sns"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_NEEDS_DEDUP = ("Invalid parameter: The topic should either have ContentBasedDeduplication enabled "
                "or MessageDeduplicationId provided explicitly")


def _refusal(call):
    """(Code, Message) of the ClientError ``call`` raises; an accepted request raises instead."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, yet it returned {out!r}")


def _delete_topic(sns, arn: str):
    """A cleanup deleting ``arn`` that treats only NotFound as already gone."""

    def undo() -> None:
        try:
            sns.delete_topic(TopicArn=arn)
        except ClientError as err:
            if err.response["Error"]["Code"] != "NotFound":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTopic on an existing FIFO name returns its ARN for the attributes it holds but refuses
    another ContentBasedDeduplication, which Publish shows unchanged until SetTopicAttributes moves it.
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-behav-sns-cbdre-") + ".fifo"
    held = {"FifoTopic": "true", "ContentBasedDeduplication": "false"}
    arn = sns.create_topic(Name=name, Attributes=held, Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(_delete_topic(sns, arn))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"CreateTopic returned {arn!r}")

    again = sns.create_topic(Name=name, Attributes=dict(held))["TopicArn"]
    ctx.on_cleanup(_delete_topic(sns, again))
    assert again == arn, "CreateTopic with the held attributes returned a different ARN"

    flipped = {"FifoTopic": "true", "ContentBasedDeduplication": "true"}
    got = _refusal(lambda: sns.create_topic(Name=name, Attributes=flipped))
    assert got == ("InvalidParameter",
                   "Invalid parameter: Attributes Reason: Topic already exists with different attributes"), (
        f"CreateTopic with another ContentBasedDeduplication gave {got!r}")

    cbd = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get("ContentBasedDeduplication")
    assert cbd == "false", f"the refused create moved ContentBasedDeduplication to {cbd!r}"
    got = _refusal(lambda: sns.publish(TopicArn=arn, Message="body-a", MessageGroupId="g1"))
    assert got == ("InvalidParameter", _NEEDS_DEDUP), f"a publish without a deduplication id gave {got!r}"
    sent = sns.publish(TopicArn=arn, Message="body-a", MessageGroupId="g1", MessageDeduplicationId="d1")
    assert sent.get("MessageId") and sent.get("SequenceNumber", "").isdigit(), (
        f"a publish with a deduplication id returned {sent!r}")

    sns.set_topic_attributes(TopicArn=arn, AttributeName="ContentBasedDeduplication", AttributeValue="true")
    now = sns.create_topic(Name=name, Attributes=dict(flipped))["TopicArn"]
    ctx.on_cleanup(_delete_topic(sns, now))
    assert now == arn, "after SetTopicAttributes, CreateTopic with the new attributes returned another ARN"
    implicit = sns.publish(TopicArn=arn, Message="body-b", MessageGroupId="g1")
    assert implicit.get("MessageId") and implicit.get("SequenceNumber", "").isdigit(), (
        f"a publish relying on content-based deduplication returned {implicit!r}")
    assert int(implicit["SequenceNumber"]) > int(sent["SequenceNumber"]), (
        f"sequence {implicit['SequenceNumber']!r} does not follow {sent['SequenceNumber']!r} in the group")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
