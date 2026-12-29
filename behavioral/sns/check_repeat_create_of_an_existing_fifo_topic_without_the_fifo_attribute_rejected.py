"""repeat-create-of-an-existing-fifo-topic-without-the-fifo-attribute-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeat-create-of-an-existing-fifo-topic-without-the-fifo-attribute-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Repeating CreateTopic for an existing FIFO topic without FifoTopic "true" is refused, the
    topic stays FIFO, and the repeat that names FifoTopic "true" returns the same ARN.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-sns-fifonoattr-") + ".fifo"
    topic_arn = sns.create_topic(Name=name, Attributes={"FifoTopic": "true"},
                                 Tags=[{"Key": "sim2real", "Value": "fifo-noattr"}])["TopicArn"]
    ctx.on_cleanup(_undo(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
                        topic_arn), f"TopicArn {topic_arn!r} does not name the topic {name!r}"

    got = _refusal(lambda: sns.create_topic(Name=name))
    assert got == ("InvalidParameter", "Invalid parameter: Topic Name"), (
        f"repeating CreateTopic of the FIFO topic with no attributes answered {got!r}")
    got = _refusal(lambda: sns.create_topic(Name=name, Attributes={"FifoTopic": "false"}))
    assert got == ("InvalidParameter", "Invalid parameter: Topic Name"), (
        f"repeating CreateTopic of the FIFO topic with FifoTopic=false answered {got!r}")

    attrs = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert attrs.get("FifoTopic") == "true", (
        f"after the refused repeats the topic reads FifoTopic={attrs.get('FifoTopic')!r}")

    again = sns.create_topic(Name=name, Attributes={"FifoTopic": "true"})["TopicArn"]
    assert again == topic_arn, f"the repeat naming FifoTopic=true returned {again!r}, not the topic"
    seq = sns.publish(TopicArn=topic_arn, Message="still-fifo", MessageGroupId="g",
                      MessageDeduplicationId="d1").get("SequenceNumber")
    assert isinstance(seq, str) and seq.isdigit(), (
        f"a publish to the FIFO topic returned SequenceNumber {seq!r}; expected a decimal string")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
