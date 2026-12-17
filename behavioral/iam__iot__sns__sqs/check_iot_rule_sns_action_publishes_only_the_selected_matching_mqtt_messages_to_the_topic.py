"""iot-rule-sns-action-publishes-only-the-selected-matching-mqtt-messages-to-the-topic."""
from __future__ import annotations

import json
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-rule-sns-action-publishes-only-the-selected-matching-mqtt-messages-to-the-topic"
GROUP = "cross-service"
SERVICES = ["iam", "iot", "sns", "sqs"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _create_rule(iot, name: str, payload: dict) -> None:
    """CreateTopicRule checks that IoT can assume the action role; a fresh role may still propagate."""
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=name, topicRulePayload=payload, tags="sim2real=iot-sns")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _data_host(ctx, iot) -> str:
    """The account's iot:Data-ATS host; on first use its DNS record can take a minute to appear."""
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    last = None
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            socket.getaddrinfo(*ctx.endpoint_host(host, 443))
            return host
        except OSError as exc:
            last = exc
            time.sleep(2)
    raise AssertionError(f"the iot:Data-ATS host never resolved: {last!r}")


def _receive(sqs, url: str) -> list[dict]:
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for msg in resp.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An IoT rule's SNS action publishes the SQL projection of each matching MQTT message to the
    topic, and a message the WHERE clause excludes never reaches the topic's queue subscriber.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/sns-rule-action.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-iotsns")

    role = base[:64]
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": "iot-sns"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    queue_url = sqs.create_queue(QueueName=base, tags={"sim2real": "iot-sns"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topic_arn = sns.create_topic(Name=base, Tags=[{"Key": "sim2real", "Value": "iot-sns"}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    iam.put_role_policy(RoleName=role, PolicyName="publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    }))

    mqtt_root = f"sim2real/{base}"
    rule = base.replace("-", "_")
    _create_rule(iot, rule, {
        "sql": f"SELECT temp, topic(3) AS device FROM '{mqtt_root}/+' WHERE temp > 50",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"sns": {"targetArn": topic_arn, "roleArn": role_arn, "messageFormat": "RAW"}}],
    })
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                             "ResourceNotFoundException"))

    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(_data_host(ctx, iot)))

    def publish(device: str, temp: int) -> None:
        data.publish(topic=f"{mqtt_root}/{device}", qos=1,
                     payload=json.dumps({"temp": temp, "unit": "C"}).encode())

    # The role's publish grant may still be propagating: repeat a matching warm-up message
    # until one arrives, so every later miss is the rule's doing and not IAM's.
    seen: list[dict] = []
    for _ in range(8):
        publish("warmup", 99)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not seen:
            seen = _receive(sqs, queue_url)
        if seen:
            break
    assert seen, "no warm-up notification reached the queue through the IoT rule's SNS action"

    publish("alpha", 70)
    publish("beta", 20)
    publish("gamma", 90)

    deliveries: list[dict] = []
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        deliveries += [m for m in _receive(sqs, queue_url)
                       if json.loads(m["Message"]).get("device") != "warmup"]
        if len(deliveries) >= 2:
            break
    # Keep reading after both matches arrive, so a late delivery of the excluded message is caught.
    tail = time.monotonic() + 15
    while time.monotonic() < tail:
        deliveries += [m for m in _receive(sqs, queue_url)
                       if json.loads(m["Message"]).get("device") != "warmup"]

    for env in deliveries:
        assert env.get("Type") == "Notification", f"expected an SNS Notification envelope, got {env!r}"
        assert env.get("TopicArn") == topic_arn, (
            f"the notification names another topic: {env.get('TopicArn')!r}")
    # SNS and SQS deliver at least once: a repeated delivery of one message counts once.
    distinct = {json.dumps(json.loads(env["Message"]), sort_keys=True) for env in deliveries}
    bodies = sorted((json.loads(body) for body in distinct), key=lambda b: b["device"])
    assert bodies == [{"temp": 70, "device": "alpha"}, {"temp": 90, "device": "gamma"}], (
        "expected exactly the two projected matches (alpha 70, gamma 90) and nothing for beta 20, "
        f"got {bodies!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
