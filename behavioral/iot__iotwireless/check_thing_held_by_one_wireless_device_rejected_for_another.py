"""thing-held-by-one-wireless-device-rejected-for-another."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-held-by-one-wireless-device-rejected-for-another"
GROUP = "thing-binding"
SERVICES = ["iot", "iotwireless"]

_MARK = [{"Key": "sim2real", "Value": "thing-single-holder"}]
_ID_FORM = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped_id(value: str, kind: str) -> None:
    """Confirm an IoT Wireless id is a lowercase UUID."""
    assert _ID_FORM.fullmatch(value or ""), f"{kind} id {value!r} is not a UUID"


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` that ``fn`` is refused with; an accepted call raises."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {accepted!r}")


def _destination(ctx, iw, iam) -> str:
    """A RuleName destination whose role IoT Wireless may assume."""
    role = ctx.unique_name("sim2real-xsvc-iotw-one-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iotwireless.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_MARK)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-iotw-oned-")
    for attempt in range(7):
        try:
            iw.create_destination(Name=name, ExpressionType="RuleName", Expression="sim2real_idle",
                                  RoleArn=arn, Tags=_MARK)
            break
        except ClientError as exc:
            # the fresh role reads as invalid until IAM has propagated it
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 6:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(_teardown(lambda: iw.delete_destination(Name=name), "ResourceNotFoundException"))
    return name


def _device(ctx, iw, destination: str, dev_profile: str, svc_profile: str) -> str:
    device = iw.create_wireless_device(
        Type="LoRaWAN", Name=ctx.unique_name("sim2real-xsvc-iotw-onew-"),
        DestinationName=destination, Tags=_MARK,
        LoRaWAN={"DeviceProfileId": dev_profile, "ServiceProfileId": svc_profile,
                 "DevEui": secrets.token_hex(8),
                 "OtaaV1_0_x": {"AppKey": secrets.token_hex(16), "AppEui": secrets.token_hex(8)}},
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_wireless_device(Id=device),
                             "ResourceNotFoundException"))
    _shaped_id(device, "wireless device")
    return device


def _holder_of(iw, device: str):
    return iw.get_wireless_device(Identifier=device, IdentifierType="WirelessDeviceId").get(
        "ThingArn")


def _until_holds(iw, device: str, expected, budget_s: float = 60.0) -> None:
    """Read the device until its ThingArn is ``expected``; raise with the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        current = _holder_of(iw, device)
        if current == expected:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"device ThingArn is {current!r}, wanted {expected!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An AWS IoT thing bound to one wireless device is refused to a second device with a
    conflict that leaves both bindings unchanged; once the first device lets go, it binds.
    """
    iot = ctx.client("iot")
    iw = ctx.client("iotwireless")
    iam = ctx.client("iam")

    destination = _destination(ctx, iw, iam)
    dev_profile = iw.create_device_profile(Name=ctx.unique_name("sim2real-xsvc-iotw-onep-"),
                                           LoRaWAN={"MacVersion": "1.0.3"}, Tags=_MARK)["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_device_profile(Id=dev_profile),
                             "ResourceNotFoundException"))
    _shaped_id(dev_profile, "device profile")
    svc_profile = iw.create_service_profile(Name=ctx.unique_name("sim2real-xsvc-iotw-ones-"),
                                            LoRaWAN={}, Tags=_MARK)["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_service_profile(Id=svc_profile),
                             "ResourceNotFoundException"))
    _shaped_id(svc_profile, "service profile")
    holder = _device(ctx, iw, destination, dev_profile, svc_profile)
    rival = _device(ctx, iw, destination, dev_profile, svc_profile)

    thing = ctx.unique_name("sim2real-xsvc-iotw-onet-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    arn_form = rf"arn:aws:iot:{re.escape(ctx.region)}:\d{{12}}:thing/{re.escape(thing)}"
    assert re.fullmatch(arn_form, thing_arn), f"the new thing's ARN reads {thing_arn!r}"

    iw.associate_wireless_device_with_thing(Id=holder, ThingArn=thing_arn)
    ctx.on_cleanup(_teardown(lambda: iw.disassociate_wireless_device_from_thing(Id=holder),
                             "ResourceNotFoundException"))
    _until_holds(iw, holder, thing_arn)

    got = _refusal(lambda: iw.associate_wireless_device_with_thing(Id=rival, ThingArn=thing_arn))
    assert got == ("ConflictException", "ThingName was attached to other WirelessDevice"), (
        f"binding a held thing to a second device gave {got!r}")
    assert _holder_of(iw, rival) is None, "the refused binding still attached the thing to it"
    owner = iw.get_wireless_device(Identifier=thing, IdentifierType="ThingName")
    assert owner["Id"] == holder, f"after the refusal the thing resolves to {owner.get('Id')!r}"

    iw.disassociate_wireless_device_from_thing(Id=holder)
    _until_holds(iw, holder, None)
    iw.associate_wireless_device_with_thing(Id=rival, ThingArn=thing_arn)
    ctx.on_cleanup(_teardown(lambda: iw.disassociate_wireless_device_from_thing(Id=rival),
                             "ResourceNotFoundException"))
    _until_holds(iw, rival, thing_arn)
    new_owner = iw.get_wireless_device(Identifier=thing, IdentifierType="ThingName")
    assert new_owner["Id"] == rival, f"the released thing resolves to {new_owner.get('Id')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
