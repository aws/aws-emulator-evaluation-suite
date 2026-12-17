"""tag-resource-on-a-subscription-arn-rejected-while-its-topic-takes-the-same-tag."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-on-a-subscription-arn-rejected-while-its-topic-takes-the-same-tag"
GROUP = "tagging"
SERVICES = ["sns"]

_NOT_TAGGABLE = "Invalid parameter: The given ARN is not supported by tagging operations"


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success raises with what it returned."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop(call, *gone_codes):
    """Cleanup running ``call``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _tag_map(sns, arn):
    return {t["Key"]: t["Value"] for t in sns.list_tags_for_resource(ResourceArn=arn)["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Tagging addresses topics only: TagResource on a subscription ARN is refused InvalidParameter
    and stores nothing, while the identical tag on that subscription's topic is accepted.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-tags.html
    """
    sns = ctx.client("sns")
    topic_name = ctx.unique_name("sim2real-tagsub-")
    topic_arn = sns.create_topic(
        Name=topic_name, Tags=[{"Key": "sim2real", "Value": topic_name}]
    )["TopicArn"]
    ctx.on_cleanup(_drop(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    # An sqs endpoint is confirmed at once; nothing is published, so no delivery is attempted.
    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{ctx.unique_name('sim2real-tagsub-q-')}"
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_drop(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    assert sub_arn.startswith(topic_arn + ":"), (
        f"the subscription ARN should extend its topic ARN, got shape {sub_arn.count(':')} colons"
    )

    wanted = {"Key": "team", "Value": "ledger"}

    # Positive control: the topic accepts the tag and lists it beside its create-time tag.
    sns.tag_resource(ResourceArn=topic_arn, Tags=[wanted])
    topic_tags = _tag_map(sns, topic_arn)
    assert topic_tags == {"sim2real": topic_name, "team": "ledger"}, (
        f"topic tags after TagResource were {topic_tags!r}"
    )

    # The refused call: the same tag aimed at the subscription.
    got = _refused(lambda: sns.tag_resource(
        ResourceArn=sub_arn, Tags=[{"Key": "owner", "Value": "billing"}]
    ))
    assert got == ("InvalidParameter", _NOT_TAGGABLE), (
        f"TagResource on a subscription ARN answered {got!r}"
    )

    # Nothing was stored: the subscription has no tag view, and the topic did not absorb the tag.
    got = _refused(lambda: sns.list_tags_for_resource(ResourceArn=sub_arn))
    assert got == ("InvalidParameter", _NOT_TAGGABLE), (
        f"ListTagsForResource on a subscription ARN answered {got!r}"
    )
    got = _refused(lambda: sns.untag_resource(ResourceArn=sub_arn, TagKeys=["owner"]))
    assert got == ("InvalidParameter", _NOT_TAGGABLE), (
        f"UntagResource on a subscription ARN answered {got!r}"
    )
    topic_tags = _tag_map(sns, topic_arn)
    assert topic_tags == {"sim2real": topic_name, "team": "ledger"}, (
        f"the refused subscription tag changed the topic's tags to {topic_tags!r}"
    )

    # The subscription itself is untouched by the refusals.
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    seen = (attrs.get("TopicArn") == topic_arn, attrs.get("Protocol"), attrs.get("Endpoint") == queue_arn)
    assert seen == (True, "sqs", True), f"subscription after the refusals read {seen!r}"

    # The topic still takes a further tag after the refusals.
    sns.tag_resource(ResourceArn=topic_arn, Tags=[{"Key": "owner", "Value": "billing"}])
    topic_tags = _tag_map(sns, topic_arn)
    assert topic_tags == {"sim2real": topic_name, "team": "ledger", "owner": "billing"}, (
        f"topic tags after the follow-up TagResource were {topic_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
