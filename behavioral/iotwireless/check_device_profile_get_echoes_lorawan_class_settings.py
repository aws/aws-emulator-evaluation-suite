"""device-profile-get-echoes-lorawan-class-settings."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-profile-get-echoes-lorawan-class-settings"
GROUP = "device-profile-read"
SERVICES = ["iotwireless"]

_LORAWAN = {
    "MacVersion": "1.0.3",
    "RegParamsRevision": "RP002-1.0.1",
    "RfRegion": "US915",
    "MaxEirp": 13,
    "SupportsJoin": True,
    "Supports32BitFCnt": True,
    "SupportsClassB": True,
    "ClassBTimeout": 8,
    "PingSlotPeriod": 128,
    "PingSlotDr": 8,
    "PingSlotFreq": 9233000,
    "SupportsClassC": True,
    "ClassCTimeout": 30,
}


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless the delete succeeds or the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _wait_for(ctx, read, done, what: str):
    """Poll ``read`` until ``done`` accepts its value, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = max(10.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _listed_profile(client, profile_id: str):
    token = None
    while True:
        page = client.list_device_profiles(**({"NextToken": token} if token else {}))
        for entry in page["DeviceProfileList"]:
            if entry["Id"] == profile_id:
                return entry
        token = page.get("NextToken")
        if not token:
            return None


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetDeviceProfile returns every LoRaWAN class B, class C and join setting a device profile was
    created with under the Id and ARN the create returned, until the profile is deleted.
    """
    wireless = ctx.client("iotwireless")
    name = ctx.unique_name("sim2real-dp-classes-")

    created = wireless.create_device_profile(
        Name=name,
        LoRaWAN=dict(_LORAWAN),
        Tags=[{"Key": "sim2real", "Value": "device-profile-read"}],
    )
    profile_id = created["Id"]
    ctx.on_cleanup(
        _teardown(lambda: wireless.delete_device_profile(Id=profile_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", profile_id), (
        f"CreateDeviceProfile returned an Id of shape {profile_id!r}"
    )
    arn_shape = rf"arn:aws[a-z-]*:iotwireless:{re.escape(ctx.region)}:\d{{12}}:DeviceProfile/{profile_id}"
    assert re.fullmatch(arn_shape, created["Arn"]), (
        f"CreateDeviceProfile returned an ARN of shape {created['Arn']!r}"
    )
    assert created["Arn"].split(":")[4] == ctx.account, "the profile ARN names an account other than the caller's"

    got = wireless.get_device_profile(Id=profile_id)
    assert (got["Id"], got["Arn"], got["Name"]) == (profile_id, created["Arn"], name), (
        f"GetDeviceProfile identified the profile as {(got.get('Id'), got.get('Name'))!r}"
    )
    lorawan = got.get("LoRaWAN") or {}
    echoed = {k: lorawan.get(k) for k in _LORAWAN}
    assert echoed == _LORAWAN, f"GetDeviceProfile LoRaWAN settings were {echoed!r}, expected {_LORAWAN!r}"
    assert "Sidewalk" not in got, f"a LoRaWAN profile was read back with Sidewalk settings {got['Sidewalk']!r}"

    entry = _wait_for(
        ctx,
        lambda: _listed_profile(wireless, profile_id),
        lambda e: e is not None,
        "the new device profile appearing in ListDeviceProfiles",
    )
    assert (entry["Name"], entry["Arn"]) == (name, created["Arn"]), (
        f"ListDeviceProfiles listed the profile as {entry!r}"
    )
    tag_map = {t["Key"]: t["Value"] for t in wireless.list_tags_for_resource(ResourceArn=created["Arn"])["Tags"]}
    assert tag_map == {"sim2real": "device-profile-read"}, f"the profile's tags were {tag_map!r}"

    wireless.delete_device_profile(Id=profile_id)
    code, message = _error(lambda: wireless.get_device_profile(Id=profile_id))
    assert code == "ResourceNotFoundException", (
        f"GetDeviceProfile on the deleted profile gave {code!r}: {message!r}"
    )
    lead = "Cannot complete the step because resource is not found, with resource type DeviceProfile, resource Id "
    assert message.startswith(lead) and message.endswith(f" {profile_id}"), (
        f"the not-found message does not follow the DeviceProfile template ending in the deleted Id: {message!r}"
    )
    code, _ = _error(lambda: wireless.delete_device_profile(Id=profile_id))
    assert code == "ResourceNotFoundException", f"a second DeleteDeviceProfile gave {code!r}"
    _wait_for(
        ctx,
        lambda: _listed_profile(wireless, profile_id),
        lambda e: e is None,
        "the deleted device profile leaving ListDeviceProfiles",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
