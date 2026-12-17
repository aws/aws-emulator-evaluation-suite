"""sqs-action-use-base64-writes-the-base64-of-what-its-plain-twin-writes."""
from __future__ import annotations

import base64
import binascii
import json
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-action-use-base64-writes-the-base64-of-what-its-plain-twin-writes"
GROUP = "rule-actions"
SERVICES = ["iot", "sqs"]

_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-b64-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _sender_role(ctx, iam, queue_arns: list[str]) -> str:
    """A role the rules engine assumes, allowed only to send to the given queues."""
    name = ctx.unique_name("sim2real-xsvc-b64-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                             "NoSuchEntity"))
    return arn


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


def _create_rule(ctx, iot, rule: str, payload: dict) -> None:
    """CreateTopicRule, retried while IoT cannot yet assume a role created moments ago."""
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=payload, tags=f"sim2real={CHECK}")
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                             "ResourceNotFoundException"))


def _data_client(ctx, iot):
    """An iot-data client on the account's published ATS data host, once its name resolves."""
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    deadline = time.monotonic() + 180
    while True:
        try:
            socket.getaddrinfo(*ctx.endpoint_host(host, 443))
            break
        except OSError as exc:
            if time.monotonic() > deadline:
                raise AssertionError(f"the published data host never resolved: {exc!r}") from exc
            time.sleep(2)
    return ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))


def _bodies(sqs, url: str, want: int, budget_s: float) -> list[str]:
    """Message bodies from ``url`` until ``want`` arrived, then one more empty read; deletes each."""
    got: list[str] = []
    deadline = time.monotonic() + budget_s
    while True:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", [])
        for m in msgs:
            got.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if len(got) >= want and not msgs:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(got)} of {want} message(s) reached the queue in {budget_s}s")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An IoT rule's SQS action with useBase64 writes the base64 of the very bytes its plain twin
    action writes for the same published message, so consumers can carry any payload safely.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/sqs-rule-action.html
    """
    iot, sqs, iam = ctx.client("iot"), ctx.client("sqs"), ctx.client("iam")

    plain_url, plain_arn = _new_queue(ctx, sqs, "plain")
    encoded_url, encoded_arn = _new_queue(ctx, sqs, "enc")
    role_arn = _sender_role(ctx, iam, [plain_arn, encoded_arn])

    base = ctx.unique_name("sim2real-xsvc-b64-")
    topic = f"sim2real/{base}/reading"
    rule = base.replace("-", "_")
    _create_rule(ctx, iot, rule, {
        "sql": f"SELECT * FROM '{topic}'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [
            {"sqs": {"queueUrl": plain_url, "roleArn": role_arn, "useBase64": False}},
            {"sqs": {"queueUrl": encoded_url, "roleArn": role_arn, "useBase64": True}},
        ],
    })

    sent = {"probe": base, "unit": "°C", "reading": 21.5}
    _data_client(ctx, iot).publish(topic=topic, qos=1, payload=json.dumps(sent).encode("utf-8"))

    plain = _bodies(sqs, plain_url, 1, 180)
    encoded = _bodies(sqs, encoded_url, 1, 180)
    assert len(plain) == 1 and len(encoded) == 1, (
        f"one publish gave {len(plain)} plain and {len(encoded)} encoded message(s)")

    assert json.loads(plain[0]) == sent, f"the plain action wrote {plain[0]!r}, expected {sent!r}"
    try:
        decoded = base64.b64decode(encoded[0], validate=True)
    except binascii.Error as exc:
        raise AssertionError(f"the useBase64 action wrote a body that is not base64: {encoded[0]!r}") from exc
    assert decoded == plain[0].encode("utf-8"), (
        f"the useBase64 body decodes to {decoded!r}, not the plain twin's bytes {plain[0]!r}")
    assert encoded[0] == base64.b64encode(plain[0].encode("utf-8")).decode("ascii"), (
        f"the useBase64 body {encoded[0]!r} is not the canonical base64 of the plain body")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
