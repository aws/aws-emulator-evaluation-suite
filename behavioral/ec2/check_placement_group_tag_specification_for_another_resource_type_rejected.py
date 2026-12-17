"""placement-group-tag-specification-for-another-resource-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "placement-group-tag-specification-for-another-resource-type-rejected"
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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {answer!r}")


def _groups_named(ec2, name: str) -> list:
    return ec2.describe_placement_groups(Filters=[{"Name": "group-name", "Values": [name]}])["PlacementGroups"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePlacementGroup refuses a TagSpecification whose ResourceType is not placement-group.

    No group is created under that name, and the identical request naming placement-group succeeds.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-pgtype-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    def create(resource_type: str):
        return ec2.create_placement_group(
            GroupName=name, Strategy="spread",
            TagSpecifications=[{"ResourceType": resource_type, "Tags": tag_list}],
        )

    # Registered first: the refused create would otherwise leave an unreaped group if accepted.
    ctx.on_cleanup(_teardown(lambda: ec2.delete_placement_group(GroupName=name), "InvalidPlacementGroup.Unknown"))

    code, message = _refused(lambda: create("instance"))
    assert (code, message) == (
        "InvalidParameterValue", "'instance' is not a valid taggable resource type for this operation."
    ), (
        f"a TagSpecification of ResourceType 'instance' answered {(code, message)!r}"
    )
    stray = _groups_named(ec2, name)
    assert stray == [], f"the refused request left placement groups under its name: {stray!r}"

    group = create("placement-group")["PlacementGroup"]
    assert group["GroupName"] == name, f"the control created {group['GroupName']!r}"
    deadline = time.monotonic() + 60
    while True:
        found = _groups_named(ec2, name)
        if len(found) == 1 and {t["Key"]: t["Value"] for t in found[0].get("Tags", [])}.get("sim2real") == CHECK:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the control group never read back with its tags; last read {found!r}")
        time.sleep(2)
    read_tags = {t["Key"]: t["Value"] for t in found[0].get("Tags", [])}
    assert read_tags == {"sim2real": CHECK, "Name": name}, f"the control group reads tags {read_tags!r}"
    assert found[0]["Strategy"] == "spread", f"the control group reads strategy {found[0]['Strategy']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
