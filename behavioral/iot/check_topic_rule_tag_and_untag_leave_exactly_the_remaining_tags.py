"""topic-rule-tag-and-untag-leave-exactly-the-remaining-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-tag-and-untag-leave-exactly-the-remaining-tags"
GROUP = "rules"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue_role(ctx, iam, queue_arn: str) -> str:
    """A role AWS IoT may assume to send to the queue, granted inline; returns its ARN."""
    name = ctx.unique_name("sim2real-trtag-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole"},
        ]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"), "NoSuchEntity"))
    return arn


def _tags_of(iot, arn: str) -> dict:
    pages = iot.get_paginator("list_tags_for_resource").paginate(resourceArn=arn)
    return {t["Key"]: t["Value"] for page in pages for t in page.get("tags", [])}


def _tags_become(iot, arn: str, want: dict, budget_s: float) -> dict:
    """The rule's tags once they equal ``want``, or the last read when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _tags_of(iot, arn)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags given at CreateTopicRule, added by TagResource and removed by UntagResource compose on the
    rule ARN, and untagging a key the rule does not carry succeeds and changes nothing.
    """
    iot, sqs, iam = ctx.client("iot"), ctx.client("sqs"), ctx.client("iam")
    budget_s = max(15.0, min(60.0, (ctx.time_left() or 900.0) / 5))

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-trtag-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _queue_role(ctx, iam, queue_arn)

    rule = ctx.unique_name("sim2real_trtag_").replace("-", "_")
    payload = {
        "sql": "SELECT * FROM 'sim2real/trtag/in'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": True,
        "actions": [{"sqs": {"queueUrl": queue_url, "roleArn": role_arn, "useBase64": False}}],
    }
    # A new role takes a few seconds before AWS IoT can assume it; no API reports when it can.
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=payload, tags="a=1&b=2")
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or "unable to assume role" not in err["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(_teardown(lambda: iot.delete_topic_rule(ruleName=rule), "ResourceNotFoundException"))
    rule_arn = iot.get_topic_rule(ruleName=rule)["ruleArn"]
    assert rule_arn == f"arn:aws:iot:{ctx.region}:{ctx.account}:rule/{rule}", (
        "GetTopicRule returned a ruleArn not shaped arn:aws:iot:<region>:<account>:rule/<name>"
    )

    created = _tags_become(iot, rule_arn, {"a": "1", "b": "2"}, budget_s)
    assert created == {"a": "1", "b": "2"}, f"the x-amz-tagging tags a=1&b=2 read back as {created!r}"

    iot.tag_resource(resourceArn=rule_arn, tags=[{"Key": "c", "Value": "3"}])
    added = _tags_become(iot, rule_arn, {"a": "1", "b": "2", "c": "3"}, budget_s)
    assert added == {"a": "1", "b": "2", "c": "3"}, f"after TagResource c=3 the rule carried {added!r}"

    iot.untag_resource(resourceArn=rule_arn, tagKeys=["a"])
    remaining = _tags_become(iot, rule_arn, {"b": "2", "c": "3"}, budget_s)
    assert remaining == {"b": "2", "c": "3"}, f"after UntagResource a the rule carried {remaining!r}"

    answer = iot.untag_resource(resourceArn=rule_arn, tagKeys=["never-set"])
    assert answer["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"untagging an absent key answered HTTP {answer['ResponseMetadata']['HTTPStatusCode']}"
    )
    # Read twice so a late change from the no-op untag would show.
    for _ in range(2):
        after = _tags_of(iot, rule_arn)
        assert after == {"b": "2", "c": "3"}, f"untagging an absent key left the rule with {after!r}"

    kept = iot.get_topic_rule(ruleName=rule)["rule"]
    assert kept["actions"][0]["sqs"]["queueUrl"] == queue_url, "tagging changed the rule's SQS action"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
