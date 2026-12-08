"""multicast-group-listing-tracks-class-groups-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multicast-group-listing-tracks-class-groups-until-deleted"
GROUP = "multicast-group-listing"
SERVICES = ["iotwireless"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_UUID_IN_TEXT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_PAGE_SIZE = 250


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _groups(iotw) -> dict:
    """ListMulticastGroups keyed by Id: one group on the first page, then full pages along
    NextToken to the last page."""
    by_id: dict = {}
    req = {"MaxResults": 1}
    while True:
        resp = iotw.list_multicast_groups(**req)
        for group in resp["MulticastGroupList"]:
            assert group["Id"] not in by_id, f"group appeared on two pages: {group!r}"
            by_id[group["Id"]] = group
        token = resp.get("NextToken")
        if not token:
            return by_id
        assert token != req.get("NextToken"), "ListMulticastGroups returned the same NextToken"
        req.update(NextToken=token, MaxResults=_PAGE_SIZE)


def _not_found(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected not found, the call returned {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListMulticastGroups pages a Class B and a Class C group the caller created, with Name and Arn,
    while GetMulticastGroup keeps each class and RF region; a deleted group leaves the listing.
    """
    iotw = ctx.client("iotwireless")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    labels = [{"Key": "sim2real", "Value": CHECK}]

    groups: dict = {}
    for dl_class, rf_region in (("ClassB", "US915"), ("ClassC", "EU868")):
        name = ctx.unique_name("sim2real-mcl-")
        resp = iotw.create_multicast_group(
            Name=name,
            Description=f"{dl_class} downlink group",
            LoRaWAN={"RfRegion": rf_region, "DlClass": dl_class},
            Tags=labels,
        )
        gid = resp["Id"]
        ctx.on_cleanup(
            _teardown(lambda g=gid: iotw.delete_multicast_group(Id=g), "ResourceNotFoundException")
        )
        assert _UUID.match(gid), f"multicast group id is not a UUID: {gid!r}"
        arn = f"arn:{partition}:iotwireless:{ctx.region}:{ctx.account}:MulticastGroup/{gid}"
        assert resp["Arn"] == arn, f"create returned Arn {resp['Arn']!r}, expected {arn!r}"
        groups[gid] = {"Name": name, "Arn": arn, "DlClass": dl_class, "RfRegion": rf_region}

    for gid, want in groups.items():
        got = iotw.get_multicast_group(Id=gid)
        seen = {"Name": got.get("Name"), "Arn": got.get("Arn"),
                "DlClass": got["LoRaWAN"].get("DlClass"), "RfRegion": got["LoRaWAN"].get("RfRegion")}
        assert seen == want, f"GetMulticastGroup shows {seen!r}, expected {want!r}"
        counts = (got["LoRaWAN"].get("NumberOfDevicesInGroup"),
                  got["LoRaWAN"].get("NumberOfDevicesRequested"))
        assert counts == (0, 0), f"a group with no devices reports device counts {counts!r}"

    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() / 4))
    while True:
        listed = _groups(iotw)
        if set(groups) <= set(listed) or time.monotonic() > deadline:
            break
        time.sleep(2)
    for gid, want in groups.items():
        assert gid in listed, f"own multicast group absent among {len(listed)} listed group(s)"
        row = {"Name": listed[gid].get("Name"), "Arn": listed[gid].get("Arn")}
        assert row == {"Name": want["Name"], "Arn": want["Arn"]}, (
            f"ListMulticastGroups shows {row!r}, expected Name {want['Name']!r} and its Arn"
        )

    gone, kept = list(groups)
    iotw.delete_multicast_group(Id=gone)
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() / 4))
    while True:
        remaining = _groups(iotw)
        if gone not in remaining or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert gone not in remaining, "deleted multicast group is still listed"
    assert kept in remaining, "the multicast group that was not deleted left the listing"

    code, message = _not_found(lambda: iotw.get_multicast_group(Id=gone))
    got = (code, _UUID_IN_TEXT.sub("<id>", message or ""))
    want = (
        "ResourceNotFoundException",
        "Cannot complete the step because resource is not found, with resource type "
        "MulticastGroup, resource Id <id>",
    )
    assert got == want, f"GetMulticastGroup on the deleted group gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
