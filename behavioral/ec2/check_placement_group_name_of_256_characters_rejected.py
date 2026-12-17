"""placement-group-name-of-256-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "placement-group-name-of-256-characters-rejected"
GROUP = "placement-groups"
SERVICES = ["ec2"]

_NAME_LIMIT = 255


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_named(ec2, name: str):
    """Delete placement group ``name``; only its not-found code means it is already gone."""

    def undo() -> None:
        try:
            ec2.delete_placement_group(GroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidPlacementGroup.Unknown":
                raise

    return undo


def _padded(stem: str, length: int) -> str:
    assert len(stem) < length, f"name stem {stem!r} is already {len(stem)} characters"
    return stem + "n" * (length - len(stem))


def _lookup(ec2, name: str) -> list:
    return ec2.describe_placement_groups(
        Filters=[{"Name": "group-name", "Values": [name]}]
    )["PlacementGroups"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A placement group name may be up to 255 ASCII characters: a 255-character name is created
    and read back whole, and a 256-character name is refused with no group created.
    """
    ec2 = ctx.client("ec2")
    marker = [{"ResourceType": "placement-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    longest = _padded(ctx.unique_name("sim2real-pgname-"), _NAME_LIMIT)
    ec2.create_placement_group(GroupName=longest, Strategy="cluster", TagSpecifications=marker)
    ctx.on_cleanup(_delete_named(ec2, longest))
    deadline = time.monotonic() + 60.0
    while True:
        found = _lookup(ec2, longest)
        if found and found[0]["State"] == "available":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the {_NAME_LIMIT}-character group never read back available: {found!r}")
        time.sleep(1.0)
    assert found[0]["GroupName"] == longest, (
        f"name read back with {len(found[0]['GroupName'])} characters, expected {_NAME_LIMIT}"
    )

    too_long = _padded(ctx.unique_name("sim2real-pgname-"), _NAME_LIMIT + 1)
    # Registered first: if the refused create is wrongly accepted, the group is still removed.
    ctx.on_cleanup(_delete_named(ec2, too_long))
    got = _refusal(lambda: ec2.create_placement_group(
        GroupName=too_long, Strategy="cluster", TagSpecifications=marker
    ))
    expected = (
        "InvalidParameterValue",
        f"Value for parameter GroupName is invalid. Length exceeds maximum of {_NAME_LIMIT}.",
    )
    assert got == expected, f"{_NAME_LIMIT + 1}-character name: expected {expected!r}, got {got!r}"

    # A filter value is itself capped at 255 characters, so absence is read through the tag.
    deadline = time.monotonic() + 60.0
    while True:
        tagged = ec2.describe_placement_groups(
            Filters=[{"Name": "tag:sim2real", "Values": [CHECK]}]
        )["PlacementGroups"]
        names = {g["GroupName"] for g in tagged}
        if longest in names:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the tag read never showed the {_NAME_LIMIT}-character group; it saw {len(names)}")
        time.sleep(1.0)
    assert too_long not in names, "the refused create left a placement group with the 256-character name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
