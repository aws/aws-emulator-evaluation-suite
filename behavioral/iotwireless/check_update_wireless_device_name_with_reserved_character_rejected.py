"""update-wireless-device-name-with-reserved-character-rejected."""
from __future__ import annotations

import json
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-wireless-device-name-with-reserved-character-rejected"
GROUP = "wireless-device-update"
SERVICES = ["iotwireless"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the rename was accepted despite a reserved character: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateWirelessDevice refuses a new Name holding a reserved character and keeps the old
    name; the same rename with a hyphen in that position then succeeds.
    """
    iotw = ctx.client("iotwireless")
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-wdn-route-")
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
    rule = ctx.unique_name("sim2real_wdn_rule_").replace("-", "_")
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="publish-to-rule",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iot:DescribeEndpoint", "Resource": "*"},
                {"Effect": "Allow", "Action": "iot:Publish",
                 "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/$aws/rules/{rule}"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="publish-to-rule"), "NoSuchEntity"
    ))

    iot.create_topic_rule(
        ruleName=rule,
        topicRulePayload={"sql": "SELECT * FROM 'meters/uplink'", "actions": [], "ruleDisabled": True},
        tags="sim2real=wireless-device-update",
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_topic_rule(ruleName=rule), "ResourceNotFoundException"))
    destination = ctx.unique_name("sim2real-wdn-dest-")
    iotw.create_destination(
        Name=destination, ExpressionType="RuleName", Expression=rule, RoleArn=role_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iotw.delete_destination(Name=destination), "ResourceNotFoundException"))

    profile = iotw.create_device_profile(
        Name=ctx.unique_name("sim2real-wdn-dp-"), LoRaWAN={"MacVersion": "1.0.3", "RfRegion": "EU868"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    profile_id = profile["Id"]
    ctx.on_cleanup(_teardown(lambda: iotw.delete_device_profile(Id=profile_id), "ResourceNotFoundException"))
    service = iotw.create_service_profile(
        Name=ctx.unique_name("sim2real-wdn-sp-"), LoRaWAN={}, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    service_id = service["Id"]
    ctx.on_cleanup(_teardown(lambda: iotw.delete_service_profile(Id=service_id), "ResourceNotFoundException"))

    original = ctx.unique_name("sim2real-wdn-meter-")
    device = iotw.create_wireless_device(
        Type="LoRaWAN",
        Name=original,
        DestinationName=destination,
        LoRaWAN={
            "DevEui": secrets.token_hex(8),
            "DeviceProfileId": profile_id,
            "ServiceProfileId": service_id,
            "OtaaV1_0_x": {"AppKey": secrets.token_hex(16), "AppEui": secrets.token_hex(8)},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    device_id = device["Id"]
    ctx.on_cleanup(_teardown(lambda: iotw.delete_wireless_device(Id=device_id), "ResourceNotFoundException"))

    reserved = f"{original}#7"
    got = _refusal(lambda: iotw.update_wireless_device(Id=device_id, Name=reserved))
    want = (
        "ValidationException",
        "Wireless Device name contains invalid characters."
        "The following special characters are not allowed: <>^#~$",
    )
    assert got == want, f"renaming to a name with '#' answered {got!r}, expected {want!r}"

    after = iotw.get_wireless_device(Identifier=device_id, IdentifierType="WirelessDeviceId")
    assert after["Name"] == original, f"the refused rename still changed Name to {after['Name']!r}"

    allowed = f"{original}-7"
    iotw.update_wireless_device(Id=device_id, Name=allowed)
    renamed = iotw.get_wireless_device(Identifier=device_id, IdentifierType="WirelessDeviceId")
    assert renamed["Name"] == allowed, f"the legal rename left Name at {renamed['Name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
