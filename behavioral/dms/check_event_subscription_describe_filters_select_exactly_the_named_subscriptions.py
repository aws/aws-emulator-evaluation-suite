"""event-subscription-describe-filters-select-exactly-the-named-subscriptions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-describe-filters-select-exactly-the-named-subscriptions"
GROUP = "representation"
SERVICES = ["dms", "sns", "sts"]

_ABSENT = "ResourceNotFoundFault"


def _teardown(undo, *not_found: str):
    """Undo at cleanup; a failure other than the named not-found codes is raised."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _await_all_gone(ctx, dms, names: list) -> None:
    """Poll until DMS describes none of ``names``; runs after their deletes, before the topic's."""
    pending = list(names)
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while pending:
        still = []
        for name in pending:
            try:
                dms.describe_event_subscriptions(SubscriptionName=name)
                still.append(name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != _ABSENT:
                    raise
        pending = still
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} subscription(s) outlived their delete: {pending!r}")
        if pending:
            time.sleep(2)


def _ids(subs: list) -> list:
    return sorted(s["CustSubscriptionId"] for s in subs)


def _all_pages(dms, **kwargs) -> list:
    out: list = []
    for page in dms.get_paginator("describe_event_subscriptions").paginate(**kwargs):
        out.extend(page["EventSubscriptionsList"])
    return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeEventSubscriptions narrows to exactly the subscriptions an id or ARN filter names,
    a name lookup returns one, and an unfiltered paged listing contains all of them.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DescribeEventSubscriptions.html
    """
    dms = ctx.client("dms")
    sns = ctx.client("sns")
    caller = ctx.client("sts").get_caller_identity()
    account = caller["Account"]
    partition = caller["Arn"].split(":")[1]

    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-dms-esls-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic: sns.delete_topic(TopicArn=a), "NotFound"))
    assert topic.split(":")[2:5] == ["sns", ctx.region, account], f"topic ARN shape: {topic!r}"
    sns.set_topic_attributes(
        TopicArn=topic,
        AttributeName="Policy",
        AttributeValue=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "dms.amazonaws.com"},
                "Action": "sns:Publish",
                "Resource": topic,
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            }],
        }),
    )

    names = [ctx.unique_name(f"sim2real-dms-esls{i}-") for i in range(3)]
    ctx.on_cleanup(lambda subs=tuple(names): _await_all_gone(ctx, dms, list(subs)))
    for n in names:
        dms.create_event_subscription(
            SubscriptionName=n,
            SnsTopicArn=topic,
            SourceType="replication-task",
            EventCategories=["failure"],
            Enabled=False,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda sub=n: dms.delete_event_subscription(SubscriptionName=sub), _ABSENT))
    a, b, c = names

    by_id = dms.describe_event_subscriptions(
        Filters=[{"Name": "event-subscription-id", "Values": [a, b]}]
    )["EventSubscriptionsList"]
    assert _ids(by_id) == sorted([a, b]), (
        f"an id filter naming two of three subscriptions returned {len(by_id)}: "
        f"first named in it {a in _ids(by_id)}, second {b in _ids(by_id)}, unnamed {c in _ids(by_id)}"
    )

    arn_c = f"arn:{partition}:dms:{ctx.region}:{account}:es:{c}"
    by_arn = dms.describe_event_subscriptions(
        Filters=[{"Name": "event-subscription-arn", "Values": [arn_c]}]
    )["EventSubscriptionsList"]
    assert _ids(by_arn) == [c], f"an ARN filter naming one subscription returned {len(by_arn)} entries"

    by_name = dms.describe_event_subscriptions(SubscriptionName=b)["EventSubscriptionsList"]
    assert _ids(by_name) == [b], f"a name lookup returned {len(by_name)} entries, expected exactly one"
    assert by_name[0]["SnsTopicArn"] == topic and by_name[0]["EventCategoriesList"] == ["failure"], (
        f"the name lookup read back categories {by_name[0]['EventCategoriesList']!r} "
        f"and topic match {by_name[0]['SnsTopicArn'] == topic}"
    )

    listed = set(_ids(_all_pages(dms, PaginationConfig={"PageSize": 20})))
    assert set(names) <= listed, (
        f"an unfiltered paged listing is missing {len(set(names) - listed)} of the 3 subscriptions"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
