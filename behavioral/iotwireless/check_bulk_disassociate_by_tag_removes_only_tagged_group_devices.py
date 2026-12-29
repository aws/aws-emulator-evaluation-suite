"""bulk-disassociate-by-tag-removes-only-tagged-group-devices."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-disassociate-by-tag-removes-only-tagged-group-devices"
GROUP = "multicast"
SERVICES = ["iotwireless"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "iotwireless.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _members(iw, group_id: str) -> set:
    """Ids of the wireless devices ListWirelessDevices reports in multicast group ``group_id``."""
    ids, token = set(), None
    while True:
        kwargs = {"MulticastGroupId": group_id, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = iw.list_wireless_devices(**kwargs)
        ids |= {d["Id"] for d in page.get("WirelessDeviceList", [])}
        token = page.get("NextToken")
        if not token:
            return ids


def _poll(ctx, read, done, what: str):
    """Call ``read()`` until ``done(value)`` holds; raise naming ``what`` and the last value."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(150.0, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bulk disassociation filtered by a tag removes only the group's devices carrying that tag,
    as the device listing and the group's device count report it; every device stays registered.
    """
    iw = ctx.client("iotwireless")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    role_name = ctx.unique_name("sim2real-behav-iotw-bulk-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    destination = ctx.unique_name("sim2real-behav-iotw-bulk-dest-")
    iw.create_destination(Name=destination, ExpressionType="RuleName",
                          Expression="sim2real_bulk_uplinks", RoleArn=role_arn, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iw.delete_destination(Name=destination),
                             "ResourceNotFoundException"))

    device_profile = iw.create_device_profile(
        Name=ctx.unique_name("sim2real-behav-iotw-bulk-dp-"),
        LoRaWAN={"MacVersion": "1.0.3", "RfRegion": "US915", "SupportsClassC": True}, Tags=tag,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_device_profile(Id=device_profile),
                             "ResourceNotFoundException"))
    service_profile = iw.create_service_profile(
        Name=ctx.unique_name("sim2real-behav-iotw-bulk-sp-"), LoRaWAN={}, Tags=tag
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_service_profile(Id=service_profile),
                             "ResourceNotFoundException"))

    group = iw.create_multicast_group(
        Name=ctx.unique_name("sim2real-behav-iotw-bulk-mc-"),
        LoRaWAN={"RfRegion": "US915", "DlClass": "ClassC"}, Tags=tag,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iw.delete_multicast_group(Id=group),
                             "ResourceNotFoundException"))
    _assert_id(group, "the multicast group")

    cohort = ctx.unique_name("cohort-")
    devices = []
    for label in ("leaving", "staying"):
        device = iw.create_wireless_device(
            Type="LoRaWAN",
            Name=ctx.unique_name(f"sim2real-behav-iotw-bulk-{label}-"),
            DestinationName=destination,
            LoRaWAN={
                "DeviceProfileId": device_profile,
                "ServiceProfileId": service_profile,
                "DevEui": secrets.token_hex(8),
                "OtaaV1_0_x": {"AppKey": secrets.token_hex(16), "AppEui": secrets.token_hex(8)},
            },
            Tags=tag + [{"Key": "cohort", "Value": f"{cohort}-{label}"}],
        )["Id"]
        ctx.on_cleanup(_teardown(lambda d=device: iw.delete_wireless_device(Id=d),
                                 "ResourceNotFoundException"))
        _assert_id(device, f"the {label} device")
        devices.append(device)
        iw.associate_wireless_device_with_multicast_group(Id=group, WirelessDeviceId=device)

    joined = _poll(ctx, lambda: _members(iw, group), lambda m: m == set(devices),
                   "both devices to be listed in the group")
    assert joined == set(devices), f"the group lists {sorted(joined)!r}"

    leaving, staying = devices
    assert leaving != staying, "both devices were given the same id"
    iw.start_bulk_disassociate_wireless_device_from_multicast_group(
        Id=group, Tags=[{"Key": "cohort", "Value": f"{cohort}-leaving"}]
    )

    left = _poll(ctx, lambda: _members(iw, group), lambda m: leaving not in m,
                 "the tagged device to leave the group's listing")
    assert left == {staying}, (
        f"after disassociating one tag value the group lists {sorted(left)!r}, expected only the other device"
    )
    count = _poll(ctx, lambda: iw.get_multicast_group(Id=group)["LoRaWAN"]["NumberOfDevicesInGroup"],
                  lambda n: n == 1, "the group's device count to reach 1")
    assert count == 1, f"the group counts {count!r} devices"
    for device in devices:
        kept = iw.get_wireless_device(Identifier=device, IdentifierType="WirelessDeviceId")
        assert kept["Id"] == device, f"device read back as {kept['Id']!r}, expected {device!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
