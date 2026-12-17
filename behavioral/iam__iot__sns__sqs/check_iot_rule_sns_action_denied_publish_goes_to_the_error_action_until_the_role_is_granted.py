"""iot-rule-sns-action-denied-publish-goes-to-the-error-action-until-the-role-is-granted."""
from __future__ import annotations

import base64
import json
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-rule-sns-action-denied-publish-goes-to-the-error-action-until-the-role-is-granted"
GROUP = "cross-service"
SERVICES = ["iam", "iot", "sns", "sqs"]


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


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _queue(ctx, sqs, name: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "iot-sns-denied"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _drain(sqs, url: str) -> list[dict]:
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for msg in resp.get("Messages", []):
        bodies.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _wait(sqs, url: str, budget_s: float) -> list[dict]:
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = _drain(sqs, url)
        if got:
            return got
    return []


def _resolved_data_host(ctx, iot) -> str:
    """The iot:Data-ATS host, once its DNS name answers (a new account's record lags its creation)."""
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    err = None
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            socket.getaddrinfo(*ctx.endpoint_host(host, 443))
            return host
        except OSError as exc:
            err = exc
            time.sleep(2)
    raise AssertionError(f"the iot:Data-ATS host did not resolve: {err!r}")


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


@tags("axis:rejection", "cap:c7", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A rule whose role lacks sns:Publish delivers nothing to the topic and hands the original payload
    to its error action, naming the SNS action; granting sns:Publish lets the next message through.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/rule-error-handling.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-xsvc-iotdeny")

    role = stem[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "iot-sns-denied"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))

    sub_url, sub_arn_q = _queue(ctx, sqs, f"{stem}-sub")
    err_url, err_arn = _queue(ctx, sqs, f"{stem}-err")

    topic = sns.create_topic(Name=stem, Tags=[{"Key": "sim2real", "Value": "iot-sns-denied"}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sqs.set_queue_attributes(QueueUrl=sub_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": sub_arn_q,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    subscription = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=sub_arn_q,
                                 Attributes={"RawMessageDelivery": "true"},
                                 ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=subscription), "NotFound"))

    # The role may write to the error queue only: the SNS action is the one thing denied.
    iam.put_role_policy(RoleName=role, PolicyName="error-queue", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": err_arn}],
    }))

    mqtt_topic = f"sim2real/{stem}/reading"
    rule = stem.replace("-", "_")
    payload = {
        "sql": f"SELECT * FROM '{mqtt_topic}'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"sns": {"targetArn": topic, "roleArn": role_arn, "messageFormat": "RAW"}}],
        "errorAction": {"sqs": {"queueUrl": err_url, "roleArn": role_arn, "useBase64": False}},
    }
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=payload,
                                  tags="sim2real=iot-sns-denied")
            break
        except ClientError as exc:
            # a just-created role is not yet assumable by IoT
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                             "ResourceNotFoundException"))

    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(_resolved_data_host(ctx, iot)))

    # Phase 1: denied. The error action fires once IoT has tried, and failed, to publish.
    denied_body = json.dumps({"seq": "denied", "level": 3})
    errors: list[dict] = []
    for _ in range(8):  # the error-queue grant may still be propagating
        data.publish(topic=mqtt_topic, qos=1, payload=denied_body.encode())
        errors = _wait(sqs, err_url, 20)
        if errors:
            break
    assert errors, "the rule's error action never delivered to its queue while sns:Publish was denied"
    report = errors[0]
    assert report.get("ruleName") == rule, f"error report names rule {report.get('ruleName')!r}"
    assert report.get("topic") == mqtt_topic, f"error report names topic {report.get('topic')!r}"
    failures = report.get("failures")
    assert isinstance(failures, list) and len(failures) == 1, (
        f"expected one failure entry in the error report, got {failures!r}")
    assert failures[0].get("failedAction") == "SNSAction", (
        f"expected failedAction 'SNSAction', got {failures[0].get('failedAction')!r}")
    original = base64.b64decode(report["base64OriginalPayload"]).decode()
    assert original == denied_body, (
        f"the error report carries payload {original!r}, expected {denied_body!r}")
    leaked = _drain(sqs, sub_url) + _wait(sqs, sub_url, 10)
    assert leaked == [], f"the topic delivered while sns:Publish was denied: {leaked!r}"

    # Phase 2: grant exactly the missing permission; the same wiring now delivers.
    iam.put_role_policy(RoleName=role, PolicyName="topic-publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic}],
    }))
    granted_body = json.dumps({"seq": "granted", "level": 4})
    delivered: list[dict] = []
    for _ in range(8):  # until the new grant is effective for IoT
        data.publish(topic=mqtt_topic, qos=1, payload=granted_body.encode())
        delivered = _wait(sqs, sub_url, 20)
        if delivered:
            break
    assert delivered, "no message reached the topic's subscriber after sns:Publish was granted"
    assert all(d == {"seq": "granted", "level": 4} for d in delivered), (
        f"after the grant the subscriber received {delivered!r}; only the granted payload is expected")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
