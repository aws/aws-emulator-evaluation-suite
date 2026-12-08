"""update-wireless-device-moves-it-between-destinations-and-profiles."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-wireless-device-moves-it-between-destinations-and-profiles"
GROUP = "wireless-device-update"
SERVICES = ["iotwireless"]

_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _device_ids(iotw, **scope) -> set:
    """Ids of every wireless device ListWirelessDevices returns for ``scope``, across all pages."""
    ids: set = set()
    kwargs = {"MaxResults": 100, **scope}
    while True:
        page = iotw.list_wireless_devices(**kwargs)
        ids.update(d["Id"] for d in page.get("WirelessDeviceList", []))
        token = page.get("NextToken")
        if not token:
            return ids
        kwargs["NextToken"] = token


def _poll(ctx, read, done, what: str):
    """Re-read until ``done(value)`` holds; raises naming ``what`` and the last value."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read {value!r}")
        time.sleep(2)


def _rule_and_destination(ctx, iot, iotw, role_arn: str, label: str) -> str:
    """An IoT rule of the check's own and a wireless destination that routes to it."""
    rule = ctx.unique_name(f"sim2real_wdu_{label}_").replace("-", "_")
    iot.create_topic_rule(
        ruleName=rule,
        topicRulePayload={"sql": "SELECT * FROM 'lorawan/uplink'", "actions": [], "ruleDisabled": True},
        tags="sim2real=wireless-device-update",
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_topic_rule(ruleName=rule), "ResourceNotFoundException"))
    name = ctx.unique_name(f"sim2real-wdu-{label}-")
    iotw.create_destination(
        Name=name, ExpressionType="RuleName", Expression=rule, RoleArn=role_arn,
        Description=f"uplinks for {label}", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iotw.delete_destination(Name=name), "ResourceNotFoundException"))
    return name


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateWirelessDevice renames a device and moves it to another destination and device
    profile: Get reads the new values back and the filtered listings follow the move.
    """
    iotw = ctx.client("iotwireless")
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-wdu-route-")
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "iotwireless.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    role_arn = role["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="route-uplinks",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iot:DescribeEndpoint", "Resource": "*"},
                {"Effect": "Allow", "Action": "iot:Publish",
                 "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/$aws/rules/sim2real_wdu_*"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="route-uplinks"), "NoSuchEntity"
    ))

    origin_dest = _rule_and_destination(ctx, iot, iotw, role_arn, "origin")
    target_dest = _rule_and_destination(ctx, iot, iotw, role_arn, "target")

    profiles = {}
    for label in ("origin", "target"):
        profile = iotw.create_device_profile(
            Name=ctx.unique_name(f"sim2real-wdu-dp-{label}-"),
            LoRaWAN={"MacVersion": "1.0.3", "RfRegion": "US915", "SupportsJoin": True},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        profile_id = profile["Id"]
        ctx.on_cleanup(_teardown(
            lambda i=profile_id: iotw.delete_device_profile(Id=i), "ResourceNotFoundException"
        ))
        assert _UUID.match(profile_id), f"device profile Id is not a UUID: {profile_id!r}"
        profiles[label] = profile_id

    service_profile = iotw.create_service_profile(
        Name=ctx.unique_name("sim2real-wdu-sp-"), LoRaWAN={"AddGwMetadata": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    service_profile_id = service_profile["Id"]
    ctx.on_cleanup(_teardown(
        lambda: iotw.delete_service_profile(Id=service_profile_id), "ResourceNotFoundException"
    ))
    assert _UUID.match(service_profile_id), f"service profile Id is not a UUID: {service_profile_id!r}"

    dev_eui = secrets.token_hex(8)
    first_name = ctx.unique_name("sim2real-wdu-sensor-")
    created = iotw.create_wireless_device(
        Type="LoRaWAN",
        Name=first_name,
        Description="soil moisture probe, row 4",
        DestinationName=origin_dest,
        ClientRequestToken=str(uuid.uuid4()),
        LoRaWAN={
            "DevEui": dev_eui,
            "DeviceProfileId": profiles["origin"],
            "ServiceProfileId": service_profile_id,
            "OtaaV1_0_x": {"AppKey": secrets.token_hex(16), "AppEui": secrets.token_hex(8)},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    device_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: iotw.delete_wireless_device(Id=device_id), "ResourceNotFoundException"))
    assert _UUID.match(device_id), f"wireless device Id is not a UUID: {device_id!r}"

    new_name = ctx.unique_name("sim2real-wdu-sensor-moved-")
    updated = iotw.update_wireless_device(
        Id=device_id,
        Name=new_name,
        Description="soil moisture probe, row 9",
        DestinationName=target_dest,
        LoRaWAN={"DeviceProfileId": profiles["target"]},
    )
    assert updated["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"UpdateWirelessDevice answered HTTP {updated['ResponseMetadata']['HTTPStatusCode']}"
    )

    got = iotw.get_wireless_device(Identifier=device_id, IdentifierType="WirelessDeviceId")
    assert got["Id"] == device_id, f"Get returned Id {got['Id']!r}"
    assert got["Name"] == new_name, f"Name read back {got['Name']!r}, expected {new_name!r}"
    assert got["Description"] == "soil moisture probe, row 9", f"Description read back {got['Description']!r}"
    assert got["DestinationName"] == target_dest, (
        f"DestinationName read back {got['DestinationName']!r}, expected the target destination"
    )
    lora = got["LoRaWAN"]
    assert lora["DeviceProfileId"] == profiles["target"], (
        f"DeviceProfileId read back {lora['DeviceProfileId']!r}, expected the target profile"
    )
    assert lora["ServiceProfileId"] == service_profile_id, (
        f"an update that did not name ServiceProfileId changed it to {lora['ServiceProfileId']!r}"
    )
    assert lora["DevEui"] == dev_eui, f"an update that did not name DevEui changed it to {lora['DevEui']!r}"

    _poll(ctx, lambda: device_id in _device_ids(iotw, DestinationName=target_dest), bool,
          "the device never listed under its new destination")
    _poll(ctx, lambda: device_id in _device_ids(iotw, DestinationName=origin_dest), lambda v: not v,
          "the device still listed under the destination it was moved away from")
    _poll(ctx, lambda: device_id in _device_ids(iotw, DeviceProfileId=profiles["target"]), bool,
          "the device never listed under its new device profile")
    _poll(ctx, lambda: device_id in _device_ids(iotw, DeviceProfileId=profiles["origin"]), lambda v: not v,
          "the device still listed under the device profile it was moved away from")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
