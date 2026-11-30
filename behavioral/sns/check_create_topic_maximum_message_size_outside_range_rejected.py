"""create-topic-maximum-message-size-outside-range-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-maximum-message-size-outside-range-rejected"
GROUP = "topic-attributes"
SERVICES = ["sns"]

LOWEST = 1024
HIGHEST = 1024 * 1024


def _drop_topic(sns, arn):
    """DeleteTopic for ``arn``; any error other than the topic being gone raises."""

    def undo() -> None:
        try:
            sns.delete_topic(TopicArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFound":
                raise

    return undo


def _refused_create(ctx, sns, name, value) -> tuple[str, str]:
    """(code, message) of a CreateTopic with ``MaximumMessageSize=value``; a success fails."""
    try:
        made = sns.create_topic(
            Name=name, Attributes={"MaximumMessageSize": str(value)},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_drop_topic(sns, made["TopicArn"]))
    raise AssertionError(f"CreateTopic accepted MaximumMessageSize={value}")


def _not_found(sns, arn) -> tuple[str, str]:
    """(code, message) GetTopicAttributes raises for ``arn``; a topic that exists fails."""
    try:
        found = sns.get_topic_attributes(TopicArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refused CreateTopic left a topic behind: {sorted(found['Attributes'])!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTopic takes MaximumMessageSize from 1024 to 1048576 bytes: both ends are stored,
    one past either end is refused and creates no topic.
    """
    sns = ctx.client("sns")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    for value in (LOWEST, HIGHEST):
        arn = sns.create_topic(
            Name=ctx.unique_name("sim2real-sns-szok-"),
            Attributes={"MaximumMessageSize": str(value)},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["TopicArn"]
        ctx.on_cleanup(_drop_topic(sns, arn))
        stored = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get("MaximumMessageSize")
        assert stored == str(value), f"MaximumMessageSize={value} was stored as {stored!r}"

    for value in (LOWEST - 1, HIGHEST + 1):
        name = ctx.unique_name("sim2real-sns-szbad-")
        got = _refused_create(ctx, sns, name, value)
        want = (
            "InvalidParameter",
            "Invalid parameter: Attributes Reason: MaximumMessageSize: "
            f"{value} is not an integer between {LOWEST} and {HIGHEST} bytes",
        )
        assert got == want, (
            f"MaximumMessageSize={value}: unexpected refusal {got!r}"
        )
        absent = _not_found(sns, f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{name}")
        assert absent == ("NotFound", "Topic does not exist"), (
            f"reading the topic a refused create named: unexpected answer {absent!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
