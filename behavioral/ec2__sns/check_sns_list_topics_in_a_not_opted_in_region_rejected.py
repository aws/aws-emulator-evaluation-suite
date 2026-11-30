"""sns-list-topics-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sns-list-topics-in-a-not-opted-in-region-rejected"
GROUP = "topic-inventory-region-sweep"
SERVICES = ["ec2", "sns"]


def _topic_arns(sns) -> set:
    return {t["TopicArn"] for page in sns.get_paginator("list_topics").paginate()
            for t in page.get("Topics", [])}


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTopics sent to a Region the account has not opted in to is refused with
    InvalidClientTokenId, while the account's own Region lists the topic the check created.
    """
    shut = [r["RegionName"] for r in ctx.client("ec2").describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"]]
    assert shut, "no Region is reported not-opted-in, so there is nothing to send the call to"
    assert ctx.region not in shut, f"{ctx.region!r} is both the check's Region and not-opted-in"
    target = sorted(shut)[len(shut) // 2]

    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-sns-optin-")
    topic = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": name}])["TopicArn"]
    ctx.on_cleanup(lambda arn=topic: sns.delete_topic(TopicArn=arn))
    assert topic == f"arn:aws:sns:{ctx.region}:{ctx.account}:{name}", f"CreateTopic returned {topic!r}"
    assert topic in _topic_arns(sns), f"ListTopics in {ctx.region} does not list {name!r}"

    remote = ctx.client("sns", region=target)
    try:
        listed = remote.list_topics()
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        raise AssertionError(f"ListTopics in the not-opted-in Region {target!r} returned {listed!r}")
    assert err["Code"] == "InvalidClientTokenId", (
        f"ListTopics in {target!r} was refused with {err['Code']!r}, expected 'InvalidClientTokenId'")
    assert err["Message"] == "The security token included in the request is invalid.", (
        f"the InvalidClientTokenId message was {err['Message']!r}")

    attrs = sns.get_topic_attributes(TopicArn=topic)["Attributes"]
    assert attrs["TopicArn"] == topic, f"GetTopicAttributes after the refusal returned {attrs['TopicArn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
