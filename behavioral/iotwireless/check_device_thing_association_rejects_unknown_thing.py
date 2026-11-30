"""device-thing-association-rejects-unknown-thing."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-thing-association-rejects-unknown-thing"
GROUP = "thing-association"
SERVICES = ["iotwireless"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "iotwireless.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_TAG = [{"Key": "sim2real", "Value": "device-thing-association"}]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _destination(ctx, iw, iam) -> str:
    """A RuleName destination behind a role this check owns, retried while the role propagates."""
    role = ctx.unique_name("sim2real-behav-iotw-thr-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-behav-iotw-thd-")
    for attempt in range(6):
        try:
            iw.create_destination(Name=name, ExpressionType="RuleName",
                                  Expression="sim2real_thing_rule", RoleArn=role_arn, Tags=_TAG)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(_teardown(lambda: iw.delete_destination(Name=name), "ResourceNotFoundException"))
    return name


def _thing_arn_of(iw, device_id: str):
    return iw.get_wireless_device(Identifier=device_id, IdentifierType="WirelessDeviceId").get(
        "ThingArn"
    )


def _thing_becomes(iw, device_id: str, want, budget_s: float = 60.0):
    """Read the device until its ThingArn is ``want``; raise naming the last value seen."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _thing_arn_of(iw, device_id)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the device names thing {seen!r}, never {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Associating a wireless device with a thing that does not exist is refused and binds nothing,
    while the caller's own thing binds, reads back on the device, and unbinds on disassociation.
    """
    iw = ctx.client("iotwireless")
    iam = ctx.client("iam")
    iot = ctx.client("iot")

    destination = _destination(ctx, iw, iam)
    profile = iw.create_device_profile(
        Name=ctx.unique_name("sim2real-behav-iotw-thp-"), LoRaWAN={"MacVersion": "1.0.3"}, Tags=_TAG
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_device_profile(Id=profile), "ResourceNotFoundException"))
    service = iw.create_service_profile(
        Name=ctx.unique_name("sim2real-behav-iotw-ths-"), LoRaWAN={}, Tags=_TAG
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_service_profile(Id=service), "ResourceNotFoundException"))
    device = iw.create_wireless_device(
        Type="LoRaWAN", Name=ctx.unique_name("sim2real-behav-iotw-thw-"), DestinationName=destination,
        LoRaWAN={"DeviceProfileId": profile, "ServiceProfileId": service,
                 "DevEui": secrets.token_hex(8),
                 "OtaaV1_0_x": {"AppKey": secrets.token_hex(16), "AppEui": secrets.token_hex(8)}},
        Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_wireless_device(Id=device), "ResourceNotFoundException"))

    thing = ctx.unique_name("sim2real-behav-iotw-tht-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    absent = f"arn:aws:iot:{ctx.region}:{ctx.account}:thing/{ctx.unique_name('sim2real-behav-iotw-none-')}"
    got = _refusal(lambda: iw.associate_wireless_device_with_thing(Id=device, ThingArn=absent))
    assert got == ("ResourceNotFoundException", "ThingName doesn't exist"), f"associating an absent thing gave {got!r}"
    assert _thing_arn_of(iw, device) is None, "the refused association left a thing on the device"

    iw.associate_wireless_device_with_thing(Id=device, ThingArn=thing_arn)
    ctx.on_cleanup(
        _teardown(lambda: iw.disassociate_wireless_device_from_thing(Id=device),
                  "ResourceNotFoundException")
    )
    _thing_becomes(iw, device, thing_arn)

    iw.disassociate_wireless_device_from_thing(Id=device)
    _thing_becomes(iw, device, None)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
