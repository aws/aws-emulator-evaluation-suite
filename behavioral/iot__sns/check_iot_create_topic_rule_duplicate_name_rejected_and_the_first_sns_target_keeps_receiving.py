"""iot-create-topic-rule-duplicate-name-rejected-and-the-first-sns-target-keeps-receiving."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "iot-create-topic-rule-duplicate-name-rejected-and-the-first-sns-target-keeps-receiving"
GROUP = "rule-actions"
SERVICES = ["iot", "sns"]

_TAG = {"Key": "sim2real", "Value": "iot-sns-dup-rule"}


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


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


def _settled_refusal(fn) -> tuple[str, str]:
    """The refusal of ``fn`` once IoT can assume the role: it checks the role before the name."""
    for attempt in range(10):
        got = _refusal(fn)
        if got[0] != "InvalidRequestException" or "unable to assume role" not in got[1]:
            return got
        time.sleep(min(2 ** attempt, 15))
    return got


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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A second CreateTopicRule under a taken name is refused, and the rule keeps publishing
    to its first SNS topic only; once the name is freed the identical request succeeds.
    """
    iot = ctx.client("iot")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    first_topic, first_url = _topic_with_queue(ctx, sns, sqs, "first")
    second_topic, second_url = _topic_with_queue(ctx, sns, sqs, "second")
    role = _publisher_role(ctx, iam, [first_topic, second_topic])

    rule = ctx.unique_name("sim2real_xsvc_dup_").replace("-", "_")
    mqtt_topic = f"sim2real/{rule}/reading"
    sql = f"SELECT reading FROM '{mqtt_topic}'"
    _create_rule(iot, rule, _payload(sql, first_topic, role))
    ctx.on_cleanup(_teardown(lambda r=rule: iot.delete_topic_rule(ruleName=r)))

    duplicate = _payload(sql, second_topic, role)
    got = _settled_refusal(lambda: iot.create_topic_rule(ruleName=rule, topicRulePayload=duplicate))
    assert got == ("ResourceAlreadyExistsException",
                   f"Topic Rule '{rule}' already exists for account"), (
        f"a duplicate rule name was answered {got!r}")

    held = iot.get_topic_rule(ruleName=rule)["rule"]
    targets = [a["sns"]["targetArn"] for a in held["actions"]]
    assert targets == [first_topic], (
        f"after the refused duplicate the rule targets {len(targets)} topic(s); "
        f"first topic kept: {first_topic in targets}, second taken: {second_topic in targets}")

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))
    nonce = ctx.unique_name("r-")
    latency, seen = _deliver(data, sqs, mqtt_topic, {"reading": nonce}, first_url)
    assert json.loads(seen[0]["Message"]) == {"reading": nonce}, (
        f"the first topic delivered {seen[0]['Message']!r}, expected the projection of {nonce!r}")

    window = max(10.0, 3 * latency)
    stray: list[dict] = []
    until = time.monotonic() + window
    while time.monotonic() < until:
        stray.extend(_drain(sqs, second_url))
    assert stray == [], f"{len(stray)} notification(s) reached the refused rule's topic: {stray!r}"

    iot.delete_topic_rule(ruleName=rule)
    _create_rule(iot, rule, duplicate)
    after = [a["sns"]["targetArn"] for a in iot.get_topic_rule(ruleName=rule)["rule"]["actions"]]
    assert after == [second_topic], (
        f"the recreated rule targets the second topic: {second_topic in after}; "
        f"{len(after)} action(s)")
    nonce2 = ctx.unique_name("r-")
    _, moved = _deliver(data, sqs, mqtt_topic, {"reading": nonce2}, second_url)
    assert json.loads(moved[0]["Message"]) == {"reading": nonce2}, (
        f"the second topic delivered {moved[0]['Message']!r}, expected the projection of "
        f"{nonce2!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
