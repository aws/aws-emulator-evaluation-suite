"""event-subscription-malformed-source-ids-rejected-as-not-found."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-malformed-source-ids-rejected-as-not-found"
GROUP = "event-subscriptions"
SERVICES = ["neptune", "sns"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A source id that starts with a digit, ends with a hyphen or holds two hyphens in a row is
    refused as a source that cannot be found, and no subscription is made; the real group is taken.
    """
    nep = ctx.client("neptune")
    sns = ctx.client("sns")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-nepids-"),
                                 Tags=tags_)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    group = ctx.unique_name("sim2real-xsvc-neppg-")
    nep.create_db_parameter_group(DBParameterGroupName=group, DBParameterGroupFamily="neptune1.4",
                                  Description="sim2real event source", Tags=tags_)
    ctx.on_cleanup(_teardown(lambda: nep.delete_db_parameter_group(DBParameterGroupName=group),
                             "DBParameterGroupNotFound"))

    good = ctx.unique_name("sim2real-xsvc-nepok-")
    ctx.on_cleanup(_teardown(lambda: nep.delete_event_subscription(SubscriptionName=good),
                             "SubscriptionNotFound"))
    nep.create_event_subscription(SubscriptionName=good, SnsTopicArn=topic_arn,
                                  SourceType="db-parameter-group", SourceIds=[group], Tags=tags_)
    listed = nep.describe_event_subscriptions(SubscriptionName=good)["EventSubscriptionsList"]
    assert [(s["SourceIdsList"], s["SnsTopicArn"]) for s in listed] == [([group], topic_arn)], (
        f"the subscription on the real parameter group reads back as {listed!r}"
    )

    # Each id ends in a fixed tail so the refusal's message can be read at both ends.
    malformed = {"leading-digit": ("7" + group, "-src"), "trailing-hyphen": (group, "-"),
                 "double-hyphen": (group, "--src")}
    for label, (stem, tail) in malformed.items():
        source_id = stem + tail
        name = ctx.unique_name("sim2real-xsvc-nepbad-")
        ctx.on_cleanup(_teardown(lambda n=name: nep.delete_event_subscription(SubscriptionName=n),
                                 "SubscriptionNotFound"))
        refused = _refusal(lambda n=name, s=source_id: nep.create_event_subscription(
            SubscriptionName=n, SnsTopicArn=topic_arn, SourceType="db-parameter-group",
            SourceIds=[s], Tags=tags_))
        code, message = refused
        assert (code == "SourceNotFound" and message.startswith("Could not find source :")
                and message.endswith(tail) and source_id in message), (
            f"a {label} source id gave {refused!r}"
        )
        absent = _refusal(lambda n=name: nep.describe_event_subscriptions(SubscriptionName=n))
        code, message = absent
        assert (code == "SubscriptionNotFound" and message.startswith("Event Subscription ")
                and message.endswith(" not found.")), (
            f"the subscription refused for a {label} source id reads back as {absent!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
