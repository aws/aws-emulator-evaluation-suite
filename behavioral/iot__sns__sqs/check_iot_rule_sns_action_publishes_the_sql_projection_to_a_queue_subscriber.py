"""iot-rule-sns-action-publishes-the-sql-projection-to-a-queue-subscriber."""
from __future__ import annotations

import json
import socket
import time
from urllib.parse import urlsplit

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-rule-sns-action-publishes-the-sql-projection-to-a-queue-subscriber"
GROUP = "rule-actions"
SERVICES = ["iot", "sns", "sqs"]

_TAG = {"Key": "sim2real", "Value": "iot-sns-projection"}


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


def _subscribed_queue(ctx, sqs, sns, topic_arn: str) -> tuple[str, str]:
    """A queue the topic may send to, subscribed with the JSON envelope; returns (url, sub arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-iotsns-q-"), tags={_TAG["Key"]: _TAG["Value"]}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    return url, sub_arn


def _rule_role(ctx, iam, topic_arn: str) -> str:
    """A role the IoT rules engine assumes, allowed to publish to the one topic."""
    name = ctx.unique_name("sim2real-xsvc-iotsns-r-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    publish = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="publish", PolicyDocument=json.dumps(publish))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="publish"), "NoSuchEntity"))
    return arn


def _create_rule(iot, name: str, payload: dict) -> None:
    """Create the rule, waiting out IAM propagation: IoT refuses a role it cannot assume yet."""
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=name, topicRulePayload=payload,
                                  tags=f"{_TAG['Key']}={_TAG['Value']}")
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or "unable to assume role" not in err[
                    "Message"] or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))


def _drain(sqs, url: str) -> list[dict]:
    """One short receive; every message read is deleted so it is counted once."""
    msgs = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
    ).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


def _delete_topic_rule_checked(iot, **kwargs) -> None:
    """DeleteTopicRule; its UnauthorizedException counts as done only once ListTopicRules stops
    listing the rule, read again for up to 10 s since the listing can lag a delete."""
    try:
        iot.delete_topic_rule(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "UnauthorizedException":
            raise
        deadline = time.monotonic() + 10
        while True:
            names, token = set(), None
            try:
                while True:
                    page = iot.list_topic_rules(**({"nextToken": token} if token else {}))
                    names.update(r.get("ruleName") for r in page.get("rules", []))
                    token = page.get("nextToken")
                    if not token:
                        break
            except Exception:
                raise exc
            if kwargs["ruleName"] not in names:
                return
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def _data_client(ctx, iot):
    """An iot-data client for this account's ATS host. An account's first DescribeEndpoint creates
    the hostname, whose DNS record can be missing for tens of seconds and then resolve
    intermittently: wait for the record, and widen botocore's retries for EndpointConnectionError."""
    url = ctx.endpoint_url(iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"])
    dialled = urlsplit(url).hostname
    deadline = time.monotonic() + 180
    pause = 1.0
    while True:
        try:
            socket.getaddrinfo(dialled, 443)
        except OSError as exc:
            if time.monotonic() > deadline:
                raise AssertionError(f"the ATS endpoint {dialled!r} never resolved in DNS: {exc!r}")
            time.sleep(pause)
            pause = min(pause * 1.5, 8.0)
            continue
        return ctx.client("iot-data", endpoint_url=url,
                          config=Config(retries={"max_attempts": 10, "mode": "standard"}))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An IoT rule's SNS action publishes the rule's SQL projection of an MQTT message, not the
    raw payload, and the topic delivers it to its queue subscriber inside the SNS envelope.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/sns-rule-action.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-iotsns-t-"), Tags=[_TAG]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url, _ = _subscribed_queue(ctx, sqs, sns, topic_arn)
    role_arn = _rule_role(ctx, iam, topic_arn)

    run_id = ctx.unique_name("r").replace("-", "")
    device = "dev7"
    mqtt_topic = f"sim2real/{run_id}/sensors/{device}"
    rule_name = ctx.unique_name("sim2real_xsvc_iotsns_").replace("-", "_")[:128]
    _create_rule(iot, rule_name, {
        "sql": f"SELECT temp, topic(4) AS device FROM 'sim2real/{run_id}/sensors/+'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"sns": {"targetArn": topic_arn, "roleArn": role_arn,
                             "messageFormat": "RAW"}}],
    })
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule_name),
                             "ResourceNotFoundException"))
    stored = iot.get_topic_rule(ruleName=rule_name)["rule"]
    assert stored["actions"][0]["sns"]["targetArn"] == topic_arn, (
        f"the stored rule's SNS action targets {stored['actions'][0]!r}, not the created topic"
    )

    data = _data_client(ctx, iot)
    payload = {"temp": 41, "humidity": 77, "serial": run_id}

    # The role's publish permission propagates with no signal to poll: re-publish a bounded
    # number of times until the first message crosses.
    received: list[dict] = []
    for _attempt in range(6):
        data.publish(topic=mqtt_topic, qos=1, payload=json.dumps(payload).encode())
        deadline = time.monotonic() + 30
        while not received and time.monotonic() < deadline:
            received = _drain(sqs, url)
        if received:
            break
    assert received, "no notification reached the queue subscriber after six MQTT publishes"

    envelope = json.loads(received[0]["Body"])
    assert envelope.get("Type") == "Notification", (
        f"the queue received {envelope.get('Type')!r}, expected an SNS 'Notification' envelope"
    )
    assert envelope.get("TopicArn") == topic_arn, (
        f"the envelope names topic {envelope.get('TopicArn')!r}, not the rule's target topic"
    )
    projected = json.loads(envelope["Message"])
    assert projected == {"temp": 41, "device": device}, (
        f"the published message was {projected!r}; the rule projects only temp and the topic's "
        f"fourth level as device, so humidity and serial must be absent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
