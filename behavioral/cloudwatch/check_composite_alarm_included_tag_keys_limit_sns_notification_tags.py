"""composite-alarm-included-tag-keys-limit-sns-notification-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "composite-alarm-included-tag-keys-limit-sns-notification-tags"
GROUP = "server-side"
SERVICES = ["cloudwatch"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_reason(ctx, sqs, url: str, reason: str, budget_s: float = 120.0) -> dict:
    """Read the queue until the alarm payload whose NewStateReason is ``reason`` arrives."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, left))
    reasons: list = []
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in got.get("Messages", []):
            body = json.loads(json.loads(msg["Body"])["Message"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if body.get("NewStateReason") == reason:
                return body
            reasons.append(body.get("NewStateReason"))
    raise AssertionError(f"no notification with reason {reason!r} in {budget_s}s; saw {reasons!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A composite alarm with IncludedTagKeys sends SNS only its tags under those keys: a tag added
    later under another key is left out, and a listed key the alarm lacks is not invented.
    """
    sns, sqs, cw = ctx.client("sns"), ctx.client("sqs"), ctx.client("cloudwatch")

    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-behav-tagin-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-tagin-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
        }],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    composite = ctx.unique_name("sim2real-behav-tagin-")
    cw.put_composite_alarm(
        AlarmName=composite,
        AlarmRule="FALSE",
        AlarmActions=[topic],
        Tags=[
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "owner", "Value": "platform"},
            {"Key": "region-group", "Value": "west"},
            {"Key": "budget", "Value": "b-77"},
        ],
        ActionConfiguration={"AlarmTagsPropagation": {
            "Enabled": True, "IncludedTagKeys": ["owner", "region-group", "severity"]}},
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[composite]), "ResourceNotFound"))

    found = cw.describe_alarms(AlarmNames=[composite], AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]
    assert len(found) == 1, f"DescribeAlarms found {len(found)} composite alarms named {composite!r}"
    stored = found[0].get("ActionConfiguration")
    assert stored == {"AlarmTagsPropagation": {
        "Enabled": True, "IncludedTagKeys": ["owner", "region-group", "severity"]}}, (
        f"DescribeAlarms returned ActionConfiguration {stored!r}"
    )

    cw.tag_resource(ResourceARN=found[0]["AlarmArn"], Tags=[{"Key": "rotation", "Value": "week-2"}])

    reason = f"include list probe {composite[-8:]}"
    cw.set_alarm_state(AlarmName=composite, StateValue="ALARM", StateReason=reason)
    payload = _await_reason(ctx, sqs, url, reason)

    assert payload.get("AlarmName") == composite, f"notification named {payload.get('AlarmName')!r}"
    assert payload.get("AlarmRule") == "FALSE", f"AlarmRule was {payload.get('AlarmRule')!r}"
    assert payload.get("AlarmTagsStatus") == "SUCCESS", (
        f"AlarmTagsStatus was {payload.get('AlarmTagsStatus')!r}"
    )
    sent = payload.get("AlarmTags")
    assert isinstance(sent, list), f"AlarmTags was {sent!r}, expected a list of key-value objects"
    got = sorted((t["Key"], t["Value"]) for t in sent)
    assert got == [("owner", "platform"), ("region-group", "west")], (
        f"notification carried tags {got!r}, expected only owner and region-group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
