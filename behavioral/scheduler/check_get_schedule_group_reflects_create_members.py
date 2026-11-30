"""get-schedule-group-reflects-create-members."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-schedule-group-reflects-create-members"
GROUP = "round-trip"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes mean the group is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group created under a 64-character Name using every permitted punctuation mark reads back
    by GetScheduleGroup, ListScheduleGroups and ListTagsForResource with the Name and Tags it was given.
    """
    sch = ctx.client("scheduler")
    name = (ctx.unique_name("sim2real-grp-rt-") + "_v1.0-").ljust(64, "Z")
    assert len(name) == 64, f"the built Name is {len(name)} characters"
    given_tags = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "team", "Value": "Example Corp scheduling"},
    ]

    created = sch.create_schedule_group(Name=name, Tags=given_tags)
    ctx.on_cleanup(
        _teardown(lambda: sch.delete_schedule_group(Name=name), "ResourceNotFoundException")
    )
    arn = created["ScheduleGroupArn"]
    partition = arn.split(":")[1]
    expected_arn = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule-group/{name}"
    assert arn == expected_arn, f"CreateScheduleGroup returned Arn {arn!r}, expected {expected_arn!r}"

    got = sch.get_schedule_group(Name=name)
    assert got["Name"] == name, f"GetScheduleGroup Name is {got['Name']!r}, expected {name!r}"
    assert got["Arn"] == arn, f"GetScheduleGroup Arn is {got['Arn']!r}, expected {arn!r}"
    assert got["State"] == "ACTIVE", f"a new group is in state {got['State']!r}"
    assert got["CreationDate"] <= got["LastModificationDate"], (
        f"CreationDate {got['CreationDate']!r} is after LastModificationDate "
        f"{got['LastModificationDate']!r}"
    )

    pairs = {(t["Key"], t["Value"]) for t in sch.list_tags_for_resource(ResourceArn=arn)["Tags"]}
    assert pairs == {(t["Key"], t["Value"]) for t in given_tags}, (
        f"ListTagsForResource returned {sorted(pairs)!r} for the tags the create set"
    )

    projection = {k: got[k] for k in ("Arn", "CreationDate", "LastModificationDate", "Name", "State")}
    for _ in range(20):
        items = [
            g
            for page in sch.get_paginator("list_schedule_groups").paginate(NamePrefix=name)
            for g in page["ScheduleGroups"]
            if g["Name"] == name
        ]
        if items:
            break
        time.sleep(2)
    assert len(items) == 1, f"ListScheduleGroups lists the group {len(items)} times"
    assert items[0] == projection, (
        f"ListScheduleGroups item {items[0]!r} differs from GetScheduleGroup {projection!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
