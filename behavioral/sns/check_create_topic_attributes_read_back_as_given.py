"""create-topic-attributes-read-back-as-given."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-attributes-read-back-as-given"
GROUP = "topic-attributes"
SERVICES = ["sns"]


def _drop_topic(sns, arn):
    """DeleteTopic for ``arn``; any error other than the topic being gone raises."""

    def undo() -> None:
        try:
            sns.delete_topic(TopicArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFound":
                raise

    return undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each attribute CreateTopic is given comes back from GetTopicAttributes with that value,
    so a topic configured at creation needs no follow-up SetTopicAttributes.
    """
    sns = ctx.client("sns")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    name = ctx.unique_name("sim2real-sns-crattr-")
    expected_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{name}"

    access = {
        "Version": "2012-10-17",
        "Id": "owner-publish-only",
        "Statement": [
            {
                "Sid": "OwnerMayPublish",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "sns:Publish",
                "Resource": expected_arn,
            }
        ],
    }
    given = {
        "DisplayName": "Example Corp status",
        "TracingConfig": "Active",
        "MaximumMessageSize": "4096",
        "Policy": json.dumps(access),
    }

    arn = sns.create_topic(
        Name=name,
        Attributes=given,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_drop_topic(sns, arn))
    assert arn == expected_arn, f"CreateTopic returned an ARN of an unexpected form: {arn.split(':')[:5]!r}"

    got = sns.get_topic_attributes(TopicArn=arn)["Attributes"]

    for member in ("DisplayName", "TracingConfig", "MaximumMessageSize"):
        assert member in got, f"GetTopicAttributes omits {member}, which CreateTopic set; keys were {sorted(got)!r}"
        assert got[member] == given[member], (
            f"{member}: CreateTopic set {given[member]!r}, GetTopicAttributes returned {got[member]!r}"
        )

    assert "Policy" in got, f"GetTopicAttributes omits Policy, which CreateTopic set; keys were {sorted(got)!r}"
    stored = json.loads(got["Policy"])
    assert stored == access, f"the Policy given at creation came back changed: {stored!r}"

    assert got.get("TopicArn") == arn, f"TopicArn attribute does not name the created topic: {got.get('TopicArn')!r}"
    assert got.get("Owner") == ctx.account, "Owner attribute is not the creating account"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
