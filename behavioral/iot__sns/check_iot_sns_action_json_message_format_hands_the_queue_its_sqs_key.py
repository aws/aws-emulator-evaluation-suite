"""iot-sns-action-json-message-format-hands-the-queue-its-sqs-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "iot-sns-action-json-message-format-hands-the-queue-its-sqs-key"
GROUP = "rule-actions"
SERVICES = ["iot", "sns"]

_TAG = {"Key": "sim2real", "Value": "iot-sns-json-format"}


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


def _wait_for(sqs, url: str, budget_s: float = 90.0) -> list[dict]:
    """Notifications on ``url`` once at least one has arrived, within ``budget_s``."""
    until = time.monotonic() + budget_s
    while time.monotonic() < until:
        seen = _drain(sqs, url)
        if seen:
            return seen
    raise AssertionError(f"no notification reached a subscribed queue in {budget_s:.0f}s")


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """With messageFormat JSON the SNS action publishes the payload as a per-protocol message, so
    a queue subscriber gets the payload's sqs value; a RAW twin delivers the whole document.
    """
    iot = ctx.client("iot")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    json_topic, json_url = _topic_with_queue(ctx, sns, sqs, "json")
    raw_topic, raw_url = _topic_with_queue(ctx, sns, sqs, "raw")
    role = _publisher_role(ctx, iam, [json_topic, raw_topic])

    stem = ctx.unique_name("sim2real_xsvc_fmt_").replace("-", "_")
    mqtt_topic = f"sim2real/{stem}/notice"
    sql = f"SELECT * FROM '{mqtt_topic}'"
    as_json = _payload(sql, json_topic, role)
    as_json["actions"][0]["sns"]["messageFormat"] = "JSON"
    _create_rule(iot, f"{stem}_json", as_json)
    ctx.on_cleanup(_teardown(lambda r=f"{stem}_json": iot.delete_topic_rule(ruleName=r)))
    _create_rule(iot, f"{stem}_raw", _payload(sql, raw_topic, role))
    ctx.on_cleanup(_teardown(lambda r=f"{stem}_raw": iot.delete_topic_rule(ruleName=r)))

    formats = {iot.get_topic_rule(ruleName=f"{stem}_{k}")["rule"]["actions"][0]["sns"]
               ["messageFormat"] for k in ("json", "raw")}
    assert formats == {"JSON", "RAW"}, f"the two rules read back message formats {formats!r}"

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))
    nonce = ctx.unique_name("n-")
    document = {"default": f"default {nonce}", "sqs": f"queue {nonce}"}
    _, per_protocol = _deliver(data, sqs, mqtt_topic, document, json_url)
    assert per_protocol[0]["Message"] == f"queue {nonce}", (
        f"the JSON-format topic handed the queue {per_protocol[0]['Message']!r}, "
        f"expected the sqs value {document['sqs']!r}")

    whole = _wait_for(sqs, raw_url)
    assert json.loads(whole[0]["Message"]) == document, (
        f"the RAW-format topic delivered {whole[0]['Message']!r}, expected the whole document")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
