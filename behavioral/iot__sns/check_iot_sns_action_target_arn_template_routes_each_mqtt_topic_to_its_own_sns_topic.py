"""iot-sns-action-target-arn-template-routes-each-mqtt-topic-to-its-own-sns-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "iot-sns-action-target-arn-template-routes-each-mqtt-topic-to-its-own-sns-topic"
GROUP = "rule-actions"
SERVICES = ["iot", "sns"]

_TAG = {"Key": "sim2real", "Value": "iot-sns-target-template"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _topic_with_queue(ctx, sns, sqs, label: str) -> tuple[str, str]:
    """An SNS topic and an SQS queue subscribed to it; returns (topic arn, queue url)."""
    topic = sns.create_topic(Name=ctx.unique_name(f"sim2real-xsvc-{label}-"),
                             Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-{label}-"),
                           tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return topic, url


def _publisher_role(ctx, iam, topics: list[str]) -> str:
    """A role the rules engine assumes, allowed only sns:Publish on the given topics."""
    name = ctx.unique_name("sim2real-xsvc-iotsns-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sns:Publish", "Resource": topics}]}
    iam.put_role_policy(RoleName=name, PolicyName="publish", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="publish"), "NoSuchEntity"))
    return arn


def _payload(sql: str, topic: str, role: str) -> dict:
    return {"sql": sql, "awsIotSqlVersion": "2016-03-23", "ruleDisabled": False,
            "actions": [{"sns": {"targetArn": topic, "roleArn": role, "messageFormat": "RAW"}}]}


def _create_rule(iot, name: str, payload: dict) -> None:
    """CreateTopicRule, retried only while IoT cannot yet pass the freshly created role."""
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=name, topicRulePayload=payload)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _publish(data, topic: str, body: dict) -> None:
    """One MQTT publish over HTTPS; a new account's data endpoint may take a while to resolve."""
    for attempt in range(10):
        try:
            data.publish(topic=topic, qos=1, payload=json.dumps(body).encode())
            return
        except EndpointConnectionError:
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _drain(sqs, url: str) -> list[dict]:
    """The SNS notifications one short receive finds, deleted so each is counted once."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append(json.loads(m["Body"]))
    return out


def _deliver(data, sqs, mqtt_topic: str, body: dict, url: str) -> tuple[float, list[dict]]:
    """Publish until ``url`` holds a notification, republishing while the role propagates."""
    start = time.monotonic()
    for _ in range(8):
        _publish(data, mqtt_topic, body)
        until = time.monotonic() + 15
        while time.monotonic() < until:
            seen = _drain(sqs, url)
            if seen:
                return time.monotonic() - start, seen
    raise AssertionError(f"no notification reached the subscribed queue after 8 publishes "
                         f"to {mqtt_topic!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An SNS action whose targetArn ends in the ${topic(3)} substitution template publishes each
    MQTT message to the SNS topic its third topic level names, and to no other.
    """
    iot = ctx.client("iot")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    north_topic, north_url = _topic_with_queue(ctx, sns, sqs, "north")
    south_topic, south_url = _topic_with_queue(ctx, sns, sqs, "south")
    role = _publisher_role(ctx, iam, [north_topic, south_topic])

    prefix = north_topic.rsplit(":", 1)[0]
    assert prefix == south_topic.rsplit(":", 1)[0], "the two topics differ outside their names"
    rule = ctx.unique_name("sim2real_xsvc_tpl_").replace("-", "_")
    sql = f"SELECT reading FROM 'sim2real/{rule}/+'"
    _create_rule(iot, rule, _payload(sql, prefix + ":${topic(3)}", role))
    ctx.on_cleanup(_teardown(lambda r=rule: iot.delete_topic_rule(ruleName=r)))

    stored = iot.get_topic_rule(ruleName=rule)["rule"]["actions"][0]["sns"]["targetArn"]
    assert stored.endswith(":${topic(3)}"), (
        f"the stored targetArn ends {stored.rsplit(':', 1)[-1]!r}, not the template")

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))
    north_name, south_name = north_topic.rsplit(":", 1)[1], south_topic.rsplit(":", 1)[1]
    north_nonce, south_nonce = ctx.unique_name("n-"), ctx.unique_name("s-")
    latency, north = _deliver(data, sqs, f"sim2real/{rule}/{north_name}",
                              {"reading": north_nonce}, north_url)
    _, south = _deliver(data, sqs, f"sim2real/{rule}/{south_name}",
                        {"reading": south_nonce}, south_url)

    until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < until:
        north.extend(_drain(sqs, north_url))
        south.extend(_drain(sqs, south_url))
    north_got = {json.loads(m["Message"])["reading"] for m in north}
    south_got = {json.loads(m["Message"])["reading"] for m in south}
    assert north_got == {north_nonce}, (
        f"the north topic carried readings {north_got!r}, expected only {north_nonce!r}")
    assert south_got == {south_nonce}, (
        f"the south topic carried readings {south_got!r}, expected only {south_nonce!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
