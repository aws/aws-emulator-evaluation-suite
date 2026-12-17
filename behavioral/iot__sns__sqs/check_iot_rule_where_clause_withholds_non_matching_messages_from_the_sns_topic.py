"""iot-rule-where-clause-withholds-non-matching-messages-from-the-sns-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-rule-where-clause-withholds-non-matching-messages-from-the-sns-topic"
GROUP = "rule-actions"
SERVICES = ["iot", "sns", "sqs"]

_TAG = {"Key": "sim2real", "Value": "iot-sns-where"}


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


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule whose WHERE clause a message fails publishes nothing to SNS for it, while a second
    rule on the same MQTT topic without the clause carries that same message through the topic.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-sql-where.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-iotwhere-t-"), Tags=[_TAG]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url, _ = _subscribed_queue(ctx, sqs, sns, topic_arn)
    role_arn = _rule_role(ctx, iam, topic_arn)

    run_id = ctx.unique_name("r").replace("-", "")
    source = f"sim2real/{run_id}/readings"
    rules = {
        "all": f"SELECT reading, 'all' AS via FROM '{source}'",
        "hot": f"SELECT reading, 'hot' AS via FROM '{source}' WHERE temp > 30",
    }
    for label, sql in rules.items():
        name = ctx.unique_name(f"sim2real_xsvc_iotwhere_{label}_").replace("-", "_")[:128]
        _create_rule(iot, name, {
            "sql": sql,
            "awsIotSqlVersion": "2016-03-23",
            "ruleDisabled": False,
            "actions": [{"sns": {"targetArn": topic_arn, "roleArn": role_arn,
                                 "messageFormat": "RAW"}}],
        })
        ctx.on_cleanup(_teardown(lambda n=name: _delete_topic_rule_checked(iot, ruleName=n),
                                 "ResourceNotFoundException"))

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    def publish(reading: str, temp: int) -> None:
        body = json.dumps({"reading": reading, "temp": temp}).encode()
        data.publish(topic=source, qos=1, payload=body)

    seen: set[tuple[str, str]] = set()

    def collect() -> None:
        for m in _drain(sqs, url):
            projected = json.loads(json.loads(m["Body"])["Message"])
            seen.add((projected.get("reading"), projected.get("via")))

    # The role's publish permission propagates with no signal to poll: re-send a warm-up reading
    # a bounded number of times until the control rule carries one across.
    for attempt in range(6):
        publish(f"warm{attempt}", 0)
        deadline = time.monotonic() + 30
        while not any(via == "all" for _, via in seen) and time.monotonic() < deadline:
            collect()
        if any(via == "all" for _, via in seen):
            break
    assert any(via == "all" for _, via in seen), (
        f"the control rule delivered nothing after six warm-up publishes; seen {sorted(seen)!r}"
    )

    started = time.monotonic()
    publish("cold", 12)
    publish("warm", 45)
    expected = {("cold", "all"), ("warm", "all"), ("warm", "hot")}
    deadline = started + 90
    while not expected <= seen and time.monotonic() < deadline:
        collect()
    assert expected <= seen, (
        f"after both readings the queue holds {sorted(seen)!r}; expected the control rule to carry "
        f"cold and warm and the filtered rule to carry warm"
    )
    # Both rules see every message; the control's delivery of 'cold' is the barrier. Hold a
    # further window, sized from that delivery's latency, for a filtered copy of it to arrive.
    latency = time.monotonic() - started
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        collect()
    leaked = sorted(item for item in seen if item[1] == "hot" and item[0] != "warm")
    assert leaked == [], (
        f"the WHERE temp > 30 rule published readings it should have withheld: {leaked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
