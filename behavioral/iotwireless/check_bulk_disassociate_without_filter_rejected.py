"""bulk-disassociate-without-filter-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-disassociate-without-filter-rejected"
GROUP = "multicast"
SERVICES = ["iotwireless"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "iotwireless.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


_ID_FORM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _assert_id(value, what: str) -> None:
    """Assert ``value`` has the lower-case UUID form IoT Wireless gives the ids it mints."""
    assert isinstance(value, str) and _ID_FORM.fullmatch(value), f"{what} id is not a UUID: {value!r}"


def _listed(iw, group_id: str) -> set:
    """Device ids the device listing reports under multicast group ``group_id``."""
    out, token = set(), None
    while True:
        args = {"MulticastGroupId": group_id, "MaxResults": 25}
        if token:
            args["NextToken"] = token
        page = iw.list_wireless_devices(**args)
        out.update(d["Id"] for d in page.get("WirelessDeviceList", []))
        token = page.get("NextToken")
        if not token:
            return out


def _until(ctx, read, ok, what: str):
    """Re-read until ``ok`` holds for the value, bounded by the check's remaining time."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(150.0, left - 60.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last saw {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bulk disassociation naming neither a query string nor tags is refused with a
    ValidationException and leaves the group's membership as it was; adding a tag filter succeeds.
    """
    iw = ctx.client("iotwireless")
    iam = ctx.client("iam")
    label = [{"Key": "sim2real", "Value": CHECK}]

    role = ctx.unique_name("sim2real-behav-iotw-nofilt-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME, Tags=label)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    dest = ctx.unique_name("sim2real-behav-iotw-nofilt-dest-")
    iw.create_destination(Name=dest, ExpressionType="RuleName", Expression="sim2real_nofilter_uplinks",
                          RoleArn=arn, Tags=label)
    ctx.on_cleanup(_teardown(lambda: iw.delete_destination(Name=dest), "ResourceNotFoundException"))

    dp = iw.create_device_profile(
        Name=ctx.unique_name("sim2real-behav-iotw-nofilt-dp-"),
        LoRaWAN={"MacVersion": "1.0.3", "RfRegion": "US915", "SupportsClassC": True}, Tags=label,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_device_profile(Id=dp), "ResourceNotFoundException"))
    sp = iw.create_service_profile(
        Name=ctx.unique_name("sim2real-behav-iotw-nofilt-sp-"), LoRaWAN={"AddGwMetadata": True}, Tags=label
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_service_profile(Id=sp), "ResourceNotFoundException"))

    mc = iw.create_multicast_group(
        Name=ctx.unique_name("sim2real-behav-iotw-nofilt-mc-"),
        LoRaWAN={"RfRegion": "US915", "DlClass": "ClassC"}, Tags=label,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_multicast_group(Id=mc), "ResourceNotFoundException"))
    _assert_id(mc, "the multicast group")

    marker = ctx.unique_name("batch-")
    device = iw.create_wireless_device(
        Type="LoRaWAN",
        Name=ctx.unique_name("sim2real-behav-iotw-nofilt-wd-"),
        DestinationName=dest,
        LoRaWAN={
            "DeviceProfileId": dp,
            "ServiceProfileId": sp,
            "DevEui": secrets.token_hex(8),
            "OtaaV1_0_x": {"AppKey": secrets.token_hex(16), "AppEui": secrets.token_hex(8)},
        },
        Tags=label + [{"Key": "batch", "Value": marker}],
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_wireless_device(Id=device), "ResourceNotFoundException"))
    _assert_id(device, "the wireless device")
    iw.associate_wireless_device_with_multicast_group(Id=mc, WirelessDeviceId=device)
    _until(ctx, lambda: _listed(iw, mc), lambda m: m == {device}, "the device to be listed in the group")

    try:
        accepted = iw.start_bulk_disassociate_wireless_device_from_multicast_group(Id=mc)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        raise AssertionError(f"a bulk disassociation with no filter was accepted: {accepted!r}")
    assert got == ("ValidationException", "Must submit either a QueryString or Tags to filter by."), (
        f"a bulk disassociation with no filter gave {got!r}"
    )
    members = _listed(iw, mc)
    assert members == {device}, f"after the refused request the group lists {sorted(members)!r}"
    in_group = iw.get_multicast_group(Id=mc)["LoRaWAN"]["NumberOfDevicesInGroup"]
    assert in_group == 1, f"after the refused request the group counts {in_group!r} devices"

    iw.start_bulk_disassociate_wireless_device_from_multicast_group(
        Id=mc, Tags=[{"Key": "batch", "Value": marker}]
    )
    remaining = _until(ctx, lambda: _listed(iw, mc), lambda m: not m,
                       "the tag-filtered request to empty the group")
    assert remaining == set(), f"the tag-filtered request left {sorted(remaining)!r} in the group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
