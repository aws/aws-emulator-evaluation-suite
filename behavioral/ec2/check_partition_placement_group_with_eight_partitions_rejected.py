"""partition-placement-group-with-eight-partitions-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partition-placement-group-with-eight-partitions-rejected"
GROUP = "placement-groups"
SERVICES = ["ec2"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _forget_group(ec2, name: str):
    """Delete placement group ``name``; only its not-found code means it is already gone."""

    def undo() -> None:
        try:
            ec2.delete_placement_group(GroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidPlacementGroup.Unknown":
                raise

    return undo


def _groups_named(ec2, name: str) -> list:
    return ec2.describe_placement_groups(
        Filters=[{"Name": "group-name", "Values": [name]}]
    )["PlacementGroups"]


def _await_available(ec2, name: str, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        found = _groups_named(ec2, name)
        if found and found[0]["State"] == "available":
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"placement group never read back available; last read {found!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A partition placement group holds at most seven partitions: seven are accepted and read
    back, eight are refused with the exact message, and no eight-partition group exists after.
    """
    ec2 = ctx.client("ec2")
    marker = [{"ResourceType": "placement-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    at_limit = ctx.unique_name("sim2real-pg-seven-")
    ec2.create_placement_group(
        GroupName=at_limit, Strategy="partition", PartitionCount=7, TagSpecifications=marker
    )
    ctx.on_cleanup(_forget_group(ec2, at_limit))
    seven = _await_available(ec2, at_limit)
    assert seven["Strategy"] == "partition", f"strategy read back as {seven['Strategy']!r}"
    assert seven["PartitionCount"] == 7, f"PartitionCount read back as {seven.get('PartitionCount')!r}"

    past_limit = ctx.unique_name("sim2real-pg-eight-")
    # Registered first: if the refused create is wrongly accepted, the group is still removed.
    ctx.on_cleanup(_forget_group(ec2, past_limit))
    got = _refusal(lambda: ec2.create_placement_group(
        GroupName=past_limit, Strategy="partition", PartitionCount=8, TagSpecifications=marker
    ))
    expected = (
        "InvalidParameterValue",
        "Invalid value '8' for partition-count, the value must be between 1 and 7.",
    )
    assert got == expected, f"eight partitions: expected {expected!r}, got {got!r}"

    leftover = _groups_named(ec2, past_limit)
    assert leftover == [], f"the refused create left a placement group behind: {leftover!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
