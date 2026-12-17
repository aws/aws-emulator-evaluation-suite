"""mqtt-topic-destination-publishes-uplink-on-its-topic."""
from __future__ import annotations

import base64
import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mqtt-topic-destination-publishes-uplink-on-its-topic"
GROUP = "destination-routing"
SERVICES = ["iot", "iotwireless"]

_LABELS = [{"Key": "sim2real", "Value": "mqtt-destination-uplink"}]
_WIRELESS_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
# how long the sibling queue is watched once the topic's own queue has seen both uplinks
_SIBLING_WINDOW_S = 20.0


def _teardown(undo, *not_found: str):
    """A cleanup that raises on every failure except the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assumable_role(ctx, iam, principal: str, statement: dict) -> str:
    """A role ``principal`` may assume, carrying ``statement`` inline."""
    name = ctx.unique_name("sim2real-xsvc-iotw-mq-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_LABELS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _retry_on(code: str, fn):
    """Call ``fn``; while a new role is still propagating it answers ``code``, so back off."""
    for attempt in range(7):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 6:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _wireless_id(value: str, kind: str) -> None:
    """IoT Wireless identifies the devices and profiles it creates by lowercase UUIDs."""
    assert _WIRELESS_ID.fullmatch(value or ""), f"{kind} id {value!r} is not a UUID"


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-iotw-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "mqtt-destination-uplink"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    expected = rf"arn:aws:sqs:{re.escape(ctx.region)}:\d{{12}}:{re.escape(name)}"
    assert re.fullmatch(expected, arn), f"queue {label} has ARN {arn!r}"
    return url, arn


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


def _forwarding_rule(ctx, iot, topic_filter: str, role_arn: str, queue_url: str) -> None:
    """An IoT rule forwarding everything on ``topic_filter``, with its topic, into one queue."""
    rule = ctx.unique_name("sim2real_xsvc_mq_").replace("-", "_")
    body = {"sql": f"SELECT *, topic() AS on_topic FROM '{topic_filter}'",
            "awsIotSqlVersion": "2016-03-23",
            "actions": [{"sqs": {"roleArn": role_arn, "queueUrl": queue_url, "useBase64": False}}]}
    _retry_on("InvalidRequestException",
              lambda: iot.create_topic_rule(ruleName=rule, topicRulePayload=body))
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                             "ResourceNotFoundException"))


def _take(sqs, url: str, device: str, wait_s: float) -> list[dict]:
    """Bodies naming ``device`` that arrive on ``url`` within ``wait_s``."""
    stop = time.monotonic() + wait_s
    out: list[dict] = []
    while not out and time.monotonic() < stop:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=2).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            parsed = json.loads(msg["Body"])
            if parsed.get("WirelessDeviceId") == device:
                out.append(parsed)
    return out


def _drain_for(sqs, url: str, device: str, window_s: float) -> list[dict]:
    """Everything naming ``device`` that arrives on ``url`` over the whole window."""
    stop = time.monotonic() + window_s
    out: list[dict] = []
    while time.monotonic() < stop:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=2).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            parsed = json.loads(msg["Body"])
            if parsed.get("WirelessDeviceId") == device:
                out.append(parsed)
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An MqttTopic destination publishes a device's uplink to the AWS IoT message broker on
    exactly its configured topic: a rule on that topic receives it and a sibling topic does not.
    """
    iot = ctx.client("iot")
    iw = ctx.client("iotwireless")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")

    base = f"sim2real/lorawan/{secrets.token_hex(6)}"
    topic, sibling = f"{base}/uplink", f"{base}/other"
    hit_url, hit_arn = _queue(ctx, sqs, "mqh")
    miss_url, miss_arn = _queue(ctx, sqs, "mqm")
    rule_role = _assumable_role(ctx, iam, "iot.amazonaws.com", {
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": [hit_arn, miss_arn]})
    publish_role = _assumable_role(ctx, iam, "iotwireless.amazonaws.com", {
        "Effect": "Allow", "Action": ["iot:DescribeEndpoint", "iot:Publish"], "Resource": "*"})
    _forwarding_rule(ctx, iot, topic, rule_role, hit_url)
    _forwarding_rule(ctx, iot, sibling, rule_role, miss_url)

    destination = ctx.unique_name("sim2real-xsvc-iotw-mqd-")
    _retry_on("ValidationException", lambda: iw.create_destination(
        Name=destination, ExpressionType="MqttTopic", Expression=topic, RoleArn=publish_role,
        Tags=_LABELS))
    ctx.on_cleanup(_teardown(lambda: iw.delete_destination(Name=destination),
                             "ResourceNotFoundException"))

    dev_profile = iw.create_device_profile(Name=ctx.unique_name("sim2real-xsvc-iotw-mqp-"),
                                           LoRaWAN={"MacVersion": "1.0.3"}, Tags=_LABELS)["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_device_profile(Id=dev_profile),
                             "ResourceNotFoundException"))
    _wireless_id(dev_profile, "device profile")
    svc_profile = iw.create_service_profile(Name=ctx.unique_name("sim2real-xsvc-iotw-mqs-"),
                                            LoRaWAN={}, Tags=_LABELS)["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_service_profile(Id=svc_profile),
                             "ResourceNotFoundException"))
    _wireless_id(svc_profile, "service profile")
    eui = secrets.token_hex(8)
    device = iw.create_wireless_device(
        Type="LoRaWAN", Name=ctx.unique_name("sim2real-xsvc-iotw-mqw-"),
        DestinationName=destination, Tags=_LABELS,
        LoRaWAN={"DeviceProfileId": dev_profile, "ServiceProfileId": svc_profile, "DevEui": eui,
                 "OtaaV1_0_x": {"AppKey": secrets.token_hex(16), "AppEui": secrets.token_hex(8)}},
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_wireless_device(Id=device),
                             "ResourceNotFoundException"))
    _wireless_id(device, "wireless device")

    # an uplink sent while the new roles are not yet usable is lost, so resend a bounded few times
    got: list[dict] = []
    for _ in range(5):
        iw.test_wireless_device(Id=device)
        got = _take(sqs, hit_url, device, 30.0)
        if got:
            break
    assert got, "the device's uplink never reached the rule on the destination topic"
    assert got[0].get("on_topic") == topic, f"the uplink arrived on topic {got[0].get('on_topic')!r}"
    assert base64.b64decode(got[0].get("PayloadData", "")) == b"Hello", (
        f"the uplink payload was {got[0].get('PayloadData')!r}")
    assert got[0].get("WirelessMetadata", {}).get("LoRaWAN", {}).get("DevEui") == eui, (
        f"the uplink metadata was {got[0].get('WirelessMetadata')!r}")

    # a second uplink reaching the topic's own rule shows delivery is live before the sibling
    # topic is judged by a fixed window
    iw.test_wireless_device(Id=device)
    again = _take(sqs, hit_url, device, 60.0)
    assert again and again[0].get("on_topic") == topic, (
        f"a second uplink did not reach the rule on the destination topic: {again!r}")
    strays = _drain_for(sqs, miss_url, device, _SIBLING_WINDOW_S)
    assert strays == [], f"{len(strays)} uplink(s) reached the sibling topic: {strays!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
