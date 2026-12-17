"""archive-policy-on-a-standard-topic-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archive-policy-on-a-standard-topic-rejected"
GROUP = "archive-replay"
SERVICES = ["sns"]

_POLICY = json.dumps({"MessageRetentionPeriod": "1"})
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _register_delete(ctx, sns, arn: str, archiving: bool) -> None:
    """Register the topic's delete; an archiving topic has its policy cleared first."""

    def _delete(a: str = arn) -> None:
        if archiving:
            _teardown(lambda: sns.set_topic_attributes(
                TopicArn=a, AttributeName="ArchivePolicy", AttributeValue="{}"), "NotFound")()
        _teardown(lambda: sns.delete_topic(TopicArn=a), "NotFound")()

    ctx.on_cleanup(_delete)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Only FIFO topics archive: a standard topic refuses ArchivePolicy at CreateTopic (creating
    nothing) and at SetTopicAttributes (changing nothing), while a FIFO topic accepts both calls.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/message-archiving-and-replay-topic-owner.html
    """
    sns = ctx.client("sns")

    fifo_name = ctx.unique_name("sim2real-behav-sns-archstd-f-") + ".fifo"
    fifo = sns.create_topic(Name=fifo_name, Attributes={"FifoTopic": "true", "ArchivePolicy": _POLICY},
                            Tags=_TAGS)["TopicArn"]
    _register_delete(ctx, sns, fifo, archiving=True)
    fifo_attrs = sns.get_topic_attributes(TopicArn=fifo)["Attributes"]
    assert fifo_attrs.get("ArchivePolicy") == _POLICY, (
        f"a FIFO topic created with an archive policy reports {fifo_attrs.get('ArchivePolicy')!r}")

    refused_name = ctx.unique_name("sim2real-behav-sns-archstd-c-")
    refused_arn = fifo.rsplit(":", 1)[0] + ":" + refused_name
    # Registered first so a create that is wrongly accepted is still deleted.
    _register_delete(ctx, sns, refused_arn, archiving=False)
    got = _refusal(lambda: sns.create_topic(
        Name=refused_name, Attributes={"ArchivePolicy": _POLICY}, Tags=_TAGS))
    assert got == ("InvalidParameter",
                   "Invalid parameter: Attributes Reason: Unknown attribute ArchivePolicy"), (
        f"CreateTopic of a standard topic with an archive policy gave {got!r}")
    got = _refusal(lambda: sns.get_topic_attributes(TopicArn=refused_arn))
    assert got == ("NotFound", "Topic does not exist"), (
        f"the refused CreateTopic must create no topic; reading it gave {got!r}")

    standard = sns.create_topic(Name=ctx.unique_name("sim2real-behav-sns-archstd-s-"),
                                Tags=_TAGS)["TopicArn"]
    _register_delete(ctx, sns, standard, archiving=False)
    got = _refusal(lambda: sns.set_topic_attributes(
        TopicArn=standard, AttributeName="ArchivePolicy", AttributeValue=_POLICY))
    assert got == ("InvalidParameter", "Invalid parameter: AttributeName"), (
        f"SetTopicAttributes ArchivePolicy on a standard topic gave {got!r}")
    std_attrs = sns.get_topic_attributes(TopicArn=standard)["Attributes"]
    leaked = sorted(k for k in ("ArchivePolicy", "BeginningArchiveTime") if k in std_attrs)
    assert leaked == [], f"the refused SetTopicAttributes left archive attributes {leaked!r}"

    # The legal neighbour: the identical SetTopicAttributes on a FIFO topic is accepted.
    plain_fifo = sns.create_topic(
        Name=ctx.unique_name("sim2real-behav-sns-archstd-p-") + ".fifo",
        Attributes={"FifoTopic": "true"}, Tags=_TAGS)["TopicArn"]
    _register_delete(ctx, sns, plain_fifo, archiving=True)
    sns.set_topic_attributes(TopicArn=plain_fifo, AttributeName="ArchivePolicy", AttributeValue=_POLICY)
    stored = sns.get_topic_attributes(TopicArn=plain_fifo)["Attributes"].get("ArchivePolicy")
    assert stored == _POLICY, f"the FIFO topic stored archive policy {stored!r}, expected {_POLICY!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
