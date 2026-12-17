"""spread-placement-group-with-a-parent-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spread-placement-group-with-a-parent-group-rejected"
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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {answer!r}")


def _tagged(name: str) -> list:
    return [{"ResourceType": "placement-group",
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _groups_named(ec2, name: str) -> list:
    return ec2.describe_placement_groups(Filters=[{"Name": "group-name", "Values": [name]}])["PlacementGroups"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ParentGroupId is valid only for a cluster placement group: a spread group naming one is refused.

    Nothing is created under the refused name, and the same name and parent as a cluster group succeed.
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreatePlacementGroup.html
    """
    ec2 = ctx.client("ec2")
    parent_name = ctx.unique_name("sim2real-pgpar-")
    name = ctx.unique_name("sim2real-pgkid-")

    parent_id = ec2.create_placement_group(
        GroupName=parent_name, Strategy="precision-time", TagSpecifications=_tagged(parent_name)
    )["PlacementGroup"]["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_placement_group(GroupName=parent_name),
                             "InvalidPlacementGroup.Unknown"))
    assert parent_id.startswith("pg-") and len(parent_id) > 3, f"parent GroupId has shape {parent_id!r}"

    # Registered before the refused create, so a wrongly accepted group is still deleted.
    ctx.on_cleanup(_teardown(lambda: ec2.delete_placement_group(GroupName=name), "InvalidPlacementGroup.Unknown"))

    code, message = _refused(lambda: ec2.create_placement_group(
        GroupName=name, Strategy="spread", ParentGroupId=parent_id,
        TagSpecifications=_tagged(name),
    ))
    assert (code, message) == (
        "InvalidParameterValue", "Linking for spread placement group is not supported"
    ), (
        f"a spread group with ParentGroupId answered {(code, message)!r}"
    )
    stray = _groups_named(ec2, name)
    assert stray == [], f"the refused request left placement groups under its name: {stray!r}"

    ec2.create_placement_group(
        GroupName=name, Strategy="cluster", ParentGroupId=parent_id, TagSpecifications=_tagged(name)
    )
    deadline = time.monotonic() + 60
    while True:
        found = _groups_named(ec2, name)
        if len(found) == 1 and found[0].get("ParentGroupId") == parent_id:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the cluster control never read back under its parent; last read {found!r}")
        time.sleep(2)
    assert found[0]["Strategy"] == "cluster", f"the control reads strategy {found[0]['Strategy']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
