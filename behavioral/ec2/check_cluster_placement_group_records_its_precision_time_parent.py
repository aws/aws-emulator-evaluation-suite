"""cluster-placement-group-records-its-precision-time-parent."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-placement-group-records-its-precision-time-parent"
GROUP = "placement-group-parent"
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


def _tagged(name: str) -> list:
    return [{"ResourceType": "placement-group",
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _read(ec2, group_id: str, budget_s: float = 60.0) -> dict:
    """The group ``group_id`` once it reads available; raise with the last read when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        found = ec2.describe_placement_groups(GroupIds=[group_id])["PlacementGroups"]
        if len(found) == 1 and found[0].get("State") == "available":
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"placement group never read available within {budget_s}s: {found!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster placement group created with a precision-time group's id as ParentGroupId keeps it.

    DescribePlacementGroups reads the child back as cluster with that ParentGroupId, the parent as
    precision-time with none, and a cluster group created without a parent carries no ParentGroupId.
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-placement-group.html
    """
    ec2 = ctx.client("ec2")
    parent_name = ctx.unique_name("sim2real-pgpt-")
    child_name = ctx.unique_name("sim2real-pgchild-")
    plain_name = ctx.unique_name("sim2real-pgplain-")

    parent = ec2.create_placement_group(
        GroupName=parent_name, Strategy="precision-time", TagSpecifications=_tagged(parent_name)
    )["PlacementGroup"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_placement_group(GroupName=parent_name),
                             "InvalidPlacementGroup.Unknown"))
    parent_id = parent["GroupId"]
    assert parent_id.startswith("pg-") and len(parent_id) > 3, f"parent GroupId has shape {parent_id!r}"

    child = ec2.create_placement_group(
        GroupName=child_name, Strategy="cluster", ParentGroupId=parent_id, TagSpecifications=_tagged(child_name)
    )["PlacementGroup"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_placement_group(GroupName=child_name),
                             "InvalidPlacementGroup.Unknown"))
    child_id = child["GroupId"]
    assert child_id.startswith("pg-") and child_id != parent_id, f"child GroupId has shape {child_id!r}"

    plain = ec2.create_placement_group(
        GroupName=plain_name, Strategy="cluster", TagSpecifications=_tagged(plain_name)
    )["PlacementGroup"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_placement_group(GroupName=plain_name),
                             "InvalidPlacementGroup.Unknown"))
    plain_id = plain["GroupId"]
    assert plain_id.startswith("pg-") and plain_id not in (parent_id, child_id), (
        f"the parentless group's GroupId has shape {plain_id!r} or repeats another group's id"
    )

    child_read = _read(ec2, child_id)
    assert (child_read["GroupName"], child_read["Strategy"]) == (child_name, "cluster"), (
        f"the child reads back as {(child_read['GroupName'], child_read['Strategy'])!r}"
    )
    assert child_read.get("ParentGroupId") == parent_id, (
        f"the child's ParentGroupId reads {child_read.get('ParentGroupId')!r}, expected the parent's id"
    )

    parent_read = _read(ec2, parent_id)
    assert parent_read["Strategy"] == "precision-time", f"the parent's strategy reads {parent_read['Strategy']!r}"
    assert "ParentGroupId" not in parent_read, f"the parent carries ParentGroupId {parent_read['ParentGroupId']!r}"

    plain_read = _read(ec2, plain_id)
    assert (plain_read["GroupName"], plain_read["Strategy"]) == (plain_name, "cluster"), (
        f"the parentless group reads back as {(plain_read['GroupName'], plain_read['Strategy'])!r}"
    )
    assert "ParentGroupId" not in plain_read, (
        f"a cluster group created without a parent carries ParentGroupId {plain_read['ParentGroupId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
