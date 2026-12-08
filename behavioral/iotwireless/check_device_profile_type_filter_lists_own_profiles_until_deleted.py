"""device-profile-type-filter-lists-own-profiles-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-profile-type-filter-lists-own-profiles-until-deleted"
GROUP = "device-profile-listing"
SERVICES = ["iotwireless"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_UUID_IN_TEXT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_PAGE = 250


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(iotw, **filters) -> dict:
    """Every device profile ListDeviceProfiles returns, keyed by Id: a one-item first page, then
    full pages along NextToken until the listing ends."""
    seen: dict = {}
    kwargs = dict(filters, MaxResults=1)
    while True:
        page = iotw.list_device_profiles(**kwargs)
        for item in page["DeviceProfileList"]:
            assert item["Id"] not in seen, f"profile id listed on two pages: {item!r}"
            seen[item["Id"]] = item
        token = page.get("NextToken")
        if not token:
            return seen
        assert token != kwargs.get("NextToken"), "ListDeviceProfiles returned the same NextToken"
        kwargs.update(NextToken=token, MaxResults=_PAGE)


def _refusal(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDeviceProfiles pages every LoRaWAN profile the caller made, with its Name and Arn, under
    the LoRaWAN type filter and unfiltered, never under Sidewalk, and drops one once deleted.
    """
    iotw = ctx.client("iotwireless")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller_arn.split(":")[1]
    labels = [{"Key": "sim2real", "Value": CHECK}]

    made: dict = {}
    for mac in ("1.0.3", "1.1"):
        name = ctx.unique_name("sim2real-dpf-")
        out = iotw.create_device_profile(Name=name, LoRaWAN={"MacVersion": mac}, Tags=labels)
        pid = out["Id"]
        ctx.on_cleanup(
            _teardown(lambda p=pid: iotw.delete_device_profile(Id=p), "ResourceNotFoundException")
        )
        assert _UUID.match(pid), f"device profile id is not a UUID: {pid!r}"
        want_arn = f"arn:{partition}:iotwireless:{ctx.region}:{ctx.account}:DeviceProfile/{pid}"
        assert out["Arn"] == want_arn, f"create returned Arn {out['Arn']!r}, expected {want_arn!r}"
        made[pid] = {"Name": name, "Arn": want_arn}

    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() / 4))
    while True:
        lorawan = _listed(iotw, DeviceProfileType="LoRaWAN")
        if set(made) <= set(lorawan) or time.monotonic() > deadline:
            break
        time.sleep(2)
    for pid, want in made.items():
        assert pid in lorawan, f"LoRaWAN listing lacks own profile; listed {len(lorawan)} others"
        got = {"Name": lorawan[pid].get("Name"), "Arn": lorawan[pid].get("Arn")}
        assert got == want, f"LoRaWAN listing shows {got!r}, expected {want!r}"

    unfiltered = _listed(iotw)
    for pid, want in made.items():
        assert pid in unfiltered, f"unfiltered listing lacks own profile; listed {len(unfiltered)}"
        got = {"Name": unfiltered[pid].get("Name"), "Arn": unfiltered[pid].get("Arn")}
        assert got == want, f"unfiltered listing shows {got!r}, expected {want!r}"

    sidewalk = _listed(iotw, DeviceProfileType="Sidewalk")
    leaked = [p for p in made if p in sidewalk]
    assert not leaked, f"{len(leaked)} LoRaWAN profile(s) listed under the Sidewalk filter"

    gone, kept = list(made)
    iotw.delete_device_profile(Id=gone)
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() / 4))
    while True:
        after = _listed(iotw, DeviceProfileType="LoRaWAN")
        if gone not in after or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert gone not in after, "deleted profile still listed under the LoRaWAN filter"
    assert kept in after, "the profile that was not deleted vanished from the LoRaWAN listing"

    code, message = _refusal(lambda: iotw.get_device_profile(Id=gone))
    got = (code, _UUID_IN_TEXT.sub("<id>", message or ""))
    want = (
        "ResourceNotFoundException",
        "Cannot complete the step because resource is not found, with resource type "
        "DeviceProfile, resource Id <id>",
    )
    assert got == want, f"GetDeviceProfile on the deleted profile gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
