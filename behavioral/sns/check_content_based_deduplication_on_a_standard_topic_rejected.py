"""content-based-deduplication-on-a-standard-topic-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "content-based-deduplication-on-a-standard-topic-rejected"
GROUP = "fifo-attributes"
SERVICES = ["sns"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ContentBasedDeduplication belongs to FIFO topics: a standard CreateTopic carrying it is refused
    and creates nothing, SetTopicAttributes on a standard topic is refused, and a FIFO topic takes it.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_SetTopicAttributes.html
    """
    sns = ctx.client("sns")
    std_name = ctx.unique_name("sim2real-behav-sns-cbdstd-s-")
    standard = sns.create_topic(Name=std_name, Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(_delete_topic(sns, standard))
    shape = rf"arn:([^:]+):sns:{re.escape(ctx.region)}:{ctx.account}:{{}}"
    placed = re.fullmatch(shape.format(re.escape(std_name)), standard)
    assert placed, f"CreateTopic returned {standard!r}"

    refused_name = ctx.unique_name("sim2real-behav-sns-cbdstd-r-")
    refused_arn = f"arn:{placed.group(1)}:sns:{ctx.region}:{ctx.account}:{refused_name}"
    # Registered before the refused call so an over-permissive create is still cleaned up.
    ctx.on_cleanup(_delete_topic(sns, refused_arn))

    got = _refusal(lambda: sns.create_topic(
        Name=refused_name, Attributes={"ContentBasedDeduplication": "true"}, Tags=_LABEL))
    assert got == ("InvalidParameter",
                   "Invalid parameter: Attributes Reason: Unknown attribute ContentBasedDeduplication"), (
        f"a standard CreateTopic with ContentBasedDeduplication gave {got!r}")
    absent = _refusal(lambda: sns.get_topic_attributes(TopicArn=refused_arn))
    assert absent == ("NotFound", "Topic does not exist"), (
        f"after the refused create, GetTopicAttributes on its ARN gave {absent!r}")

    got = _refusal(lambda: sns.set_topic_attributes(
        TopicArn=standard, AttributeName="ContentBasedDeduplication", AttributeValue="true"))
    assert got == ("InvalidParameter", "Invalid parameter: AttributeName"), (
        f"SetTopicAttributes ContentBasedDeduplication on a standard topic gave {got!r}")
    std_attrs = sns.get_topic_attributes(TopicArn=standard)["Attributes"]
    assert "ContentBasedDeduplication" not in std_attrs, (
        f"the standard topic now reports ContentBasedDeduplication={std_attrs['ContentBasedDeduplication']!r}")

    fifo_name = ctx.unique_name("sim2real-behav-sns-cbdstd-f-") + ".fifo"
    fifo = sns.create_topic(Name=fifo_name, Attributes={"FifoTopic": "true"}, Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(_delete_topic(sns, fifo))
    assert re.fullmatch(shape.format(re.escape(fifo_name)), fifo), f"CreateTopic returned {fifo!r}"
    sns.set_topic_attributes(TopicArn=fifo, AttributeName="ContentBasedDeduplication", AttributeValue="true")
    fifo_attrs = sns.get_topic_attributes(TopicArn=fifo)["Attributes"]
    assert fifo_attrs.get("ContentBasedDeduplication") == "true", (
        f"the FIFO topic reports ContentBasedDeduplication={fifo_attrs.get('ContentBasedDeduplication')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
