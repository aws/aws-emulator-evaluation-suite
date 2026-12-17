"""rule-sqs-action-base64-flag-encodes-the-payload-bytes-only-for-its-own-queue."""
from __future__ import annotations

import base64
import json
import socket
import time
from urllib.parse import urlsplit

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-sqs-action-base64-flag-encodes-the-payload-bytes-only-for-its-own-queue"
GROUP = "rule-actions"
SERVICES = ["iot", "sqs"]

_TAG_VALUE = "iot-sqs-base64-flag"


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


def _new_queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": _TAG_VALUE})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _sender_role(ctx, iam, queue_arns: list[str]) -> str:
    """A role the rules engine assumes, allowed only sqs:SendMessage on the given queues."""
    name = ctx.unique_name("sim2real-xsvc-iotb64-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="queue-send",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-send"),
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
    """CreateTopicRule checks that IoT can assume the action role; a new role needs time to settle."""
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=payload,
                                  tags=f"sim2real={_TAG_VALUE}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
            continue
        ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                                 "ResourceNotFoundException"))
        return


def _take(sqs, url: str) -> list[str]:
    """One short receive; every body read is deleted so it is seen once."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An SQS rule action with useBase64 true writes the base64 of the payload bytes, while a
    sibling action without it writes the same payload unchanged, so a consumer must decode only one.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/sqs-rule-action.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")

    plain_url, plain_arn = _new_queue(ctx, sqs, "sim2real-xsvc-iotb64-plain-")
    coded_url, coded_arn = _new_queue(ctx, sqs, "sim2real-xsvc-iotb64-coded-")
    role_arn = _sender_role(ctx, iam, [plain_arn, coded_arn])

    token = ctx.unique_name("m").replace("-", "")
    topic = f"sim2real/b64/{token}"
    rule = ctx.unique_name("sim2real_xsvc_iotb64_").replace("-", "_")
    _create_rule(ctx, iot, rule, {
        "sql": f"SELECT * FROM '{topic}'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [
            {"sqs": {"queueUrl": plain_url, "roleArn": role_arn, "useBase64": False}},
            {"sqs": {"queueUrl": coded_url, "roleArn": role_arn, "useBase64": True}},
        ],
    })

    stored = iot.get_topic_rule(ruleName=rule)["rule"]["actions"]
    flags = sorted((a["sqs"]["queueUrl"] == coded_url, bool(a["sqs"].get("useBase64"))) for a in stored)
    assert flags == [(False, False), (True, True)], (
        f"the stored rule's (is-coded-queue, useBase64) pairs were {flags!r}"
    )

    # Not JSON, so the rules engine forwards the bytes as they were published.
    payload = f"probe={token};reading=+17.5;unit=C/s&ok?".encode()
    data = _data_client(ctx, iot)

    plain: list[str] = []
    coded: list[str] = []
    # A rule created moments ago may miss the first publishes; publish again until both arrive.
    for _ in range(8):
        data.publish(topic=topic, qos=1, payload=payload)
        deadline = time.monotonic() + 15
        while (not plain or not coded) and time.monotonic() < deadline:
            plain += _take(sqs, plain_url)
            coded += _take(sqs, coded_url)
        if plain and coded:
            break
    assert plain and coded, (
        f"after eight publishes the plain queue held {len(plain)} and the coded queue {len(coded)} bodies"
    )

    want_plain = payload.decode()
    want_coded = base64.b64encode(payload).decode()
    assert set(plain) == {want_plain}, (
        f"the useBase64=false queue got {sorted(set(plain))!r}, expected the payload {want_plain!r}"
    )
    assert set(coded) == {want_coded}, (
        f"the useBase64=true queue got {sorted(set(coded))!r}, expected {want_coded!r}"
    )
    decoded = base64.b64decode(coded[0], validate=True)
    assert decoded == payload, f"the coded body decodes to {decoded!r}, not the published {payload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
