"""rule-name-destination-invokes-rule-with-device-uplink."""
from __future__ import annotations

import base64
import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-name-destination-invokes-rule-with-device-uplink"
GROUP = "destination-routing"
SERVICES = ["iot", "iotwireless"]

_TAGGED = [{"Key": "sim2real", "Value": "rule-destination-uplink"}]
_RESOURCE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Undo one create; any error but the resource's own not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assert_uuid(value: str, label: str) -> None:
    """IoT Wireless names each device and profile it creates by a lowercase UUID."""
    assert _RESOURCE_ID.fullmatch(value or ""), f"the {label} id {value!r} is not a UUID"


def _service_role(ctx, iam, service: str, actions: list[str], resource: str) -> str:
    """A role ``service`` assumes, with one inline statement allowing ``actions``."""
    name = ctx.unique_name("sim2real-xsvc-iotw-rn-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAGGED)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resource}]}
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"),
                             "NoSuchEntity"))
    return arn


def _with_propagation(fn, code: str):
    """Call ``fn``, retrying a bounded number of times while a new role reads as ``code``."""
    for attempt in range(7):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 6:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _uplinks_for(sqs, queue_url: str, device: str, wait_s: float) -> list[dict]:
    """Receive for up to ``wait_s`` and return the bodies that name ``device``."""
    deadline = time.monotonic() + wait_s
    found: list[dict] = []
    while not found and time.monotonic() < deadline:
        batch = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                    WaitTimeSeconds=2).get("Messages", [])
        for msg in batch:
            body = json.loads(msg["Body"])
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            if body.get("WirelessDeviceId") == device:
                found.append(body)
    return found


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
    """A RuleName destination hands a device's uplink straight to the named AWS IoT rule, whose
    FROM topic nothing publishes on, so the rule sees no topic and the device's own payload.
    """
    iot = ctx.client("iot")
    iw = ctx.client("iotwireless")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")

    queue_name = ctx.unique_name("sim2real-xsvc-iotw-rnq-")
    queue_url = sqs.create_queue(QueueName=queue_name,
                                 tags={"sim2real": "rule-destination-uplink"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    queue_form = rf"arn:aws:sqs:{re.escape(ctx.region)}:\d{{12}}:{re.escape(queue_name)}"
    assert re.fullmatch(queue_form, queue_arn), f"the queue's ARN reads {queue_arn!r}"
    rule_role = _service_role(ctx, iam, "iot.amazonaws.com", ["sqs:SendMessage"], queue_arn)
    dest_role = _service_role(ctx, iam, "iotwireless.amazonaws.com",
                              ["iot:DescribeEndpoint", "iot:Publish"], "*")

    rule = ctx.unique_name("sim2real_xsvc_rn_").replace("-", "_")
    silent_topic = f"sim2real/unpublished/{secrets.token_hex(6)}"
    payload = {
        "sql": f"SELECT *, topic() AS seen_topic FROM '{silent_topic}'",
        "awsIotSqlVersion": "2016-03-23",
        "actions": [{"sqs": {"roleArn": rule_role, "queueUrl": queue_url, "useBase64": False}}],
    }
    _with_propagation(lambda: iot.create_topic_rule(ruleName=rule, topicRulePayload=payload),
                      "InvalidRequestException")
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                             "ResourceNotFoundException"))

    destination = ctx.unique_name("sim2real-xsvc-iotw-rnd-")
    _with_propagation(lambda: iw.create_destination(
        Name=destination, ExpressionType="RuleName", Expression=rule, RoleArn=dest_role,
        Tags=_TAGGED), "ValidationException")
    ctx.on_cleanup(_teardown(lambda: iw.delete_destination(Name=destination),
                             "ResourceNotFoundException"))
    assert iw.get_destination(Name=destination)["Expression"] == rule, "destination lost its rule"

    dev_profile = iw.create_device_profile(Name=ctx.unique_name("sim2real-xsvc-iotw-rnp-"),
                                           LoRaWAN={"MacVersion": "1.0.3"}, Tags=_TAGGED)["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_device_profile(Id=dev_profile),
                             "ResourceNotFoundException"))
    _assert_uuid(dev_profile, "device profile")
    svc_profile = iw.create_service_profile(Name=ctx.unique_name("sim2real-xsvc-iotw-rns-"),
                                            LoRaWAN={}, Tags=_TAGGED)["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_service_profile(Id=svc_profile),
                             "ResourceNotFoundException"))
    _assert_uuid(svc_profile, "service profile")
    dev_eui = secrets.token_hex(8)
    device = iw.create_wireless_device(
        Type="LoRaWAN", Name=ctx.unique_name("sim2real-xsvc-iotw-rnw-"),
        DestinationName=destination, Tags=_TAGGED,
        LoRaWAN={"DeviceProfileId": dev_profile, "ServiceProfileId": svc_profile, "DevEui": dev_eui,
                 "OtaaV1_0_x": {"AppKey": secrets.token_hex(16), "AppEui": secrets.token_hex(8)}},
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_wireless_device(Id=device),
                             "ResourceNotFoundException"))
    _assert_uuid(device, "wireless device")

    # a test uplink sent before the roles are usable is dropped, so resend a bounded few times
    arrived: list[dict] = []
    for _ in range(5):
        iw.test_wireless_device(Id=device)
        arrived = _uplinks_for(sqs, queue_url, device, 30.0)
        if arrived:
            break
    assert arrived, "no uplink from the device reached the rule's queue"
    body = arrived[0]
    assert body.get("seen_topic") == "", (
        f"the rule saw topic {body.get('seen_topic')!r}, not a direct invocation")
    data = base64.b64decode(body.get("PayloadData", ""))
    assert data == b"Hello", f"the uplink payload decoded to {data!r}"
    lorawan = body.get("WirelessMetadata", {}).get("LoRaWAN", {})
    assert lorawan.get("DevEui") == dev_eui, f"the uplink carried DevEui {lorawan.get('DevEui')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
