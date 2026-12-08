"""multicast-group-update-applies-only-the-members-sent."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multicast-group-update-applies-only-the-members-sent"
GROUP = "multicast-groups"
SERVICES = ["iotwireless"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed_name(iw, group_id: str):
    """The Name ListMulticastGroups shows for ``group_id``, or None when it is not listed."""
    token = None
    for _ in range(100):
        page = iw.list_multicast_groups(**({"NextToken": token} if token else {}))
        for group in page["MulticastGroupList"]:
            if group.get("Id") == group_id:
                return group.get("Name")
        token = page.get("NextToken")
        if not token:
            return None
    raise AssertionError("ListMulticastGroups kept returning a NextToken after 100 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateMulticastGroup changes the name, description and downlink class it is sent and
    leaves every member it is not sent as it was, on GetMulticastGroup and in the listing.
    """
    iw = ctx.client("iotwireless")
    first_name = ctx.unique_name("sim2real-mg-upd-")
    second_name = ctx.unique_name("sim2real-mg-upd-")

    made = iw.create_multicast_group(
        Name=first_name,
        Description="downlink group before update",
        LoRaWAN={"RfRegion": "US915", "DlClass": "ClassB"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    group_id = made["Id"]
    ctx.on_cleanup(
        _teardown(lambda i=group_id: iw.delete_multicast_group(Id=i), "ResourceNotFoundException")
    )
    arn_shape = rf"arn:aws[a-z-]*:iotwireless:{re.escape(ctx.region)}:{ctx.account}:MulticastGroup/{group_id}"
    assert re.fullmatch(arn_shape, made["Arn"]), (
        f"create returned an ARN not of the form ...:MulticastGroup/<id>: {made['Arn'][-40:]!r}"
    )

    iw.update_multicast_group(
        Id=group_id, Name=second_name, LoRaWAN={"RfRegion": "US915", "DlClass": "ClassC"}
    )
    after_first = iw.get_multicast_group(Id=group_id)
    seen = (after_first["Name"], after_first["Description"], after_first["LoRaWAN"]["DlClass"])
    assert seen == (second_name, "downlink group before update", "ClassC"), (
        f"after updating Name and DlClass the group reads {seen!r}"
    )

    iw.update_multicast_group(Id=group_id, Description="downlink group after update")
    after_second = iw.get_multicast_group(Id=group_id)
    seen = (
        after_second["Id"],
        after_second["Arn"],
        after_second["Name"],
        after_second["Description"],
        after_second["LoRaWAN"]["RfRegion"],
        after_second["LoRaWAN"]["DlClass"],
    )
    want = (group_id, made["Arn"], second_name, "downlink group after update", "US915", "ClassC")
    assert seen == want, f"after updating only Description the group reads {seen!r}, expected {want!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 30.0)))
    listed = _listed_name(iw, group_id)
    while listed != second_name and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed_name(iw, group_id)
    assert listed == second_name, f"ListMulticastGroups shows the group as {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
