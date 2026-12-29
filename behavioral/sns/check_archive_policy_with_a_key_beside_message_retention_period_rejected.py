"""archive-policy-with-a-key-beside-message-retention-period-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archive-policy-with-a-key-beside-message-retention-period-rejected"
GROUP = "archive-policy"
SERVICES = ["sns"]


def _refusal(call):
    """(Code, Message) of the ClientError ``call`` raises; an accepted request raises instead."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, yet it returned {out!r}")


def _swallow_not_found(undo):
    """A cleanup running ``undo()`` that treats only NotFound as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] != "NotFound":
                raise

    return run_undo


def _archive_policy(sns, arn: str) -> dict:
    return json.loads(sns.get_topic_attributes(TopicArn=arn)["Attributes"].get("ArchivePolicy") or "{}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """MessageRetentionPeriod is an ArchivePolicy's only member: SetTopicAttributes refuses a policy
    holding a second key and keeps the stored policy, while the single-key policy is applied.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/message-archiving-and-replay-topic-owner.html
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-behav-sns-arckey-") + ".fifo"
    arn = sns.create_topic(Name=name, Attributes={"FifoTopic": "true"},
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_swallow_not_found(lambda a=arn: sns.delete_topic(TopicArn=a)))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"CreateTopic returned {arn!r}")
    # An archiving topic refuses DeleteTopic, so LIFO clears the policy before the delete above.
    ctx.on_cleanup(_swallow_not_found(lambda a=arn: sns.set_topic_attributes(
        TopicArn=a, AttributeName="ArchivePolicy", AttributeValue="{}")))

    sns.set_topic_attributes(TopicArn=arn, AttributeName="ArchivePolicy",
                             AttributeValue=json.dumps({"MessageRetentionPeriod": "2"}))
    assert _archive_policy(sns, arn) == {"MessageRetentionPeriod": "2"}, "the single-key policy was not applied"

    widened = json.dumps({"MessageRetentionPeriod": "3", "ReplayLimit": "1"})
    got = _refusal(lambda: sns.set_topic_attributes(
        TopicArn=arn, AttributeName="ArchivePolicy", AttributeValue=widened))
    assert got == ("InvalidParameter", "Invalid parameter: ArchivePolicy: JSON contains invalid field"), (
        f"an ArchivePolicy with a second key gave {got!r}")

    kept = _archive_policy(sns, arn)
    assert kept == {"MessageRetentionPeriod": "2"}, f"the refused policy changed the stored one to {kept!r}"

    sns.set_topic_attributes(TopicArn=arn, AttributeName="ArchivePolicy",
                             AttributeValue=json.dumps({"MessageRetentionPeriod": "3"}))
    after = _archive_policy(sns, arn)
    assert after == {"MessageRetentionPeriod": "3"}, (
        f"the same retention without the second key reads back as {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
