"""deleting-bound-thing-releases-wireless-device-binding."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-bound-thing-releases-wireless-device-binding"
GROUP = "thing-binding"
SERVICES = ["iot", "iotwireless"]

_LABEL = [{"Key": "sim2real", "Value": "thing-delete-release"}]
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "iotwireless.amazonaws.com"}}],
})
_DELIVER = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["iot:DescribeEndpoint", "iot:Publish"],
                   "Resource": "*"}],
})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _uuid(value: str, what: str) -> None:
    """Assert ``value`` has the UUID form IoT Wireless gives its resource ids."""
    assert _UUID.fullmatch(value or ""), f"the {what} id is not a UUID: {value!r}"


def _thing_arn(ctx, value: str, name: str) -> None:
    """Assert ``value`` is the ARN of thing ``name`` in the run's region."""
    shape = rf"arn:aws:iot:{re.escape(ctx.region)}:\d{{12}}:thing/{re.escape(name)}"
    assert re.fullmatch(shape, value or ""), f"thing {name!r} has ARN {value!r}"


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _lorawan_device(ctx, iw, iam) -> str:
    """A LoRaWAN device behind its own destination, profiles and destination role."""
    role = ctx.unique_name("sim2real-xsvc-iotw-rel-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME,
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="deliver", PolicyDocument=_DELIVER)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="deliver"),
                             "NoSuchEntity"))
    dest = ctx.unique_name("sim2real-xsvc-iotw-reld-")
    for attempt in range(7):
        try:
            iw.create_destination(Name=dest, ExpressionType="RuleName",
                                  Expression="sim2real_unused_rule", RoleArn=role_arn, Tags=_LABEL)
            break
        except ClientError as exc:
            # a new role is refused as a ValidationException until IAM propagates it
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 6:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(_teardown(lambda: iw.delete_destination(Name=dest), "ResourceNotFoundException"))
    dev_profile = iw.create_device_profile(Name=ctx.unique_name("sim2real-xsvc-iotw-relp-"),
                                           LoRaWAN={"MacVersion": "1.0.3"}, Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_device_profile(Id=dev_profile),
                             "ResourceNotFoundException"))
    _uuid(dev_profile, "device profile")
    svc_profile = iw.create_service_profile(Name=ctx.unique_name("sim2real-xsvc-iotw-rels-"),
                                            LoRaWAN={}, Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_service_profile(Id=svc_profile),
                             "ResourceNotFoundException"))
    _uuid(svc_profile, "service profile")
    device = iw.create_wireless_device(
        Type="LoRaWAN", Name=ctx.unique_name("sim2real-xsvc-iotw-relw-"), DestinationName=dest,
        LoRaWAN={"DeviceProfileId": dev_profile, "ServiceProfileId": svc_profile,
                 "DevEui": secrets.token_hex(8),
                 "OtaaV1_0_x": {"AppKey": secrets.token_hex(16), "AppEui": secrets.token_hex(8)}},
        Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_wireless_device(Id=device),
                             "ResourceNotFoundException"))
    _uuid(device, "wireless device")
    return device


def _bound_thing(iw, device: str):
    return iw.get_wireless_device(Identifier=device, IdentifierType="WirelessDeviceId").get(
        "ThingArn")


def _await_binding(iw, device: str, want, budget_s: float = 60.0) -> None:
    """Poll the device until its ThingArn equals ``want``; raise quoting the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _bound_thing(iw, device)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"device ThingArn stayed {seen!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Deleting a thing in AWS IoT that a wireless device is bound to clears the device's binding,
    so the device no longer resolves by that thing name and binds to a new thing at once.
    """
    iot = ctx.client("iot")
    iw = ctx.client("iotwireless")
    iam = ctx.client("iam")

    device = _lorawan_device(ctx, iw, iam)

    first = ctx.unique_name("sim2real-xsvc-iotw-relt-")
    first_arn = iot.create_thing(thingName=first)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=first), "ResourceNotFoundException"))
    _thing_arn(ctx, first_arn, first)
    iw.associate_wireless_device_with_thing(Id=device, ThingArn=first_arn)
    ctx.on_cleanup(_teardown(lambda: iw.disassociate_wireless_device_from_thing(Id=device),
                             "ResourceNotFoundException"))
    _await_binding(iw, device, first_arn)
    by_thing = iw.get_wireless_device(Identifier=first, IdentifierType="ThingName")
    assert by_thing["Id"] == device, f"the thing name resolved to device {by_thing.get('Id')!r}"

    iot.delete_thing(thingName=first)
    _await_binding(iw, device, None)
    code, message = _refused(
        lambda: iw.get_wireless_device(Identifier=first, IdentifierType="ThingName"))
    assert code == "ResourceNotFoundException", (
        f"resolving a device by the deleted thing's name gave {code!r}: {message!r}")
    # the not-found message names the thing that was looked up between a fixed prefix and suffix
    assert (message.startswith("Record for ") and message.endswith(" not found")
            and first in message), f"the not-found message was {message!r}"

    second = ctx.unique_name("sim2real-xsvc-iotw-relt-")
    second_arn = iot.create_thing(thingName=second)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=second), "ResourceNotFoundException"))
    _thing_arn(ctx, second_arn, second)
    iw.associate_wireless_device_with_thing(Id=device, ThingArn=second_arn)
    _await_binding(iw, device, second_arn)
    rebound = iw.get_wireless_device(Identifier=second, IdentifierType="ThingName")
    assert rebound["Id"] == device and rebound.get("ThingName") == second, (
        f"the new thing resolved to {rebound.get('Id')!r} named {rebound.get('ThingName')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
