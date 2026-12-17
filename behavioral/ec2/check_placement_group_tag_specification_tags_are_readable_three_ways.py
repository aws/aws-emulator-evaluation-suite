"""placement-group-tag-specification-tags-are-readable-three-ways."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "placement-group-tag-specification-tags-are-readable-three-ways"
GROUP = "placement-group-tagging"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(read, budget_s: float = 60.0) -> tuple[str, str]:
    """``(code, message)`` of the first refused ``read()``; raise with the last answer if none is refused."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            answer = read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted group still reads back after {budget_s}s: {answer!r}")
        time.sleep(2)


def _wait_for(read, done, what: str, budget_s: float = 60.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _as_dict(tag_list) -> dict:
    return {t["Key"]: t["Value"] for t in tag_list or []}


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags given to CreatePlacementGroup as a placement-group TagSpecification land on the group.

    DescribePlacementGroups returns them, its tag filter finds the group, and DescribeTags lists them
    under the group's id; once the group is deleted its id is no longer found.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-pgtag-")
    marker = ctx.unique_name("tier-")
    wanted = {"sim2real": CHECK, "Name": name, "tier": marker}

    group = ec2.create_placement_group(
        GroupName=name,
        Strategy="spread",
        TagSpecifications=[{"ResourceType": "placement-group",
                            "Tags": [{"Key": k, "Value": v} for k, v in wanted.items()]}],
    )["PlacementGroup"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_placement_group(GroupName=name), "InvalidPlacementGroup.Unknown"))
    group_id = group["GroupId"]
    assert group_id.startswith("pg-") and len(group_id) > 3, f"GroupId has shape {group_id!r}"

    by_id = _wait_for(
        lambda: ec2.describe_placement_groups(GroupIds=[group_id])["PlacementGroups"],
        lambda found: len(found) == 1 and _as_dict(found[0].get("Tags")) == wanted,
        "DescribePlacementGroups returning the creation tags",
    )
    assert by_id[0]["GroupName"] == name, f"the group read back is named {by_id[0]['GroupName']!r}"

    filtered = _wait_for(
        lambda: ec2.describe_placement_groups(
            Filters=[{"Name": "tag:tier", "Values": [marker]}])["PlacementGroups"],
        lambda found: [g["GroupId"] for g in found] == [group_id],
        "the tag:tier filter finding only this group",
    )
    assert filtered[0]["GroupName"] == name, f"the tag filter found {filtered[0]['GroupName']!r}"

    described = _wait_for(
        lambda: ec2.describe_tags(Filters=[{"Name": "resource-id", "Values": [group_id]}])["Tags"],
        lambda found: _as_dict(found) == wanted,
        "DescribeTags listing the creation tags",
    )
    kinds = {t["ResourceType"] for t in described}
    assert kinds == {"placement-group"}, f"DescribeTags names the resource type(s) {sorted(kinds)!r}"

    ec2.delete_placement_group(GroupName=name)
    code, message = _gone(lambda: ec2.describe_placement_groups(GroupIds=[group_id])["PlacementGroups"])
    assert (code, message) == (
        "InvalidPlacementGroup.Unknown", f"The Placement Group '{group_id}' is unknown."
    ), (
        f"reading the deleted group's id answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
