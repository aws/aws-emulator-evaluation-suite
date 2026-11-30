"""tag-query-schedule-type-filter-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-query-schedule-type-filter-rejected"
GROUP = "resource-membership"
SERVICES = ["resource-groups", "scheduler"]

_MEMBERSHIP_DEADLINE_S = 180.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _query(resource_type: str, label: str) -> dict:
    return {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps(
            {
                "ResourceTypeFilters": [resource_type],
                "TagFilters": [{"Key": "sim2real-team", "Values": [label]}],
            }
        ),
    }


def _listed_arns(rg, group: str) -> set:
    pages = rg.get_paginator("list_group_resources").paginate(Group=group)
    return {r["Identifier"]["ResourceArn"] for page in pages for r in page["Resources"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tag query naming the individual schedule type is refused, while the same tag filter on
    the schedule group type creates a group that lists the tagged schedule group.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    rg = ctx.client("resource-groups")
    sched = ctx.client("scheduler")
    label = ctx.unique_name("sim2real-xsvc-team-")

    sg_name = ctx.unique_name("sim2real-xsvc-sg-")
    sg_arn = sched.create_schedule_group(
        Name=sg_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-team", "Value": label}],
    )["ScheduleGroupArn"]
    ctx.on_cleanup(
        _teardown(lambda: sched.delete_schedule_group(Name=sg_name), "ResourceNotFoundException")
    )

    refused_name = ctx.unique_name("sim2real-xsvc-rg-")
    # Registered first: a target that wrongly accepts the query still has its group deleted.
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=refused_name), "NotFoundException"))
    got = _refusal(
        lambda: rg.create_group(
            Name=refused_name,
            ResourceQuery=_query("AWS::Scheduler::Schedule", label),
            Tags={"sim2real": CHECK},
        )
    )
    expected = (
        "BadRequestException",
        "Query not valid: One or more resource types are not valid: AWS::Scheduler::Schedule",
    )
    assert got == expected, f"a tag query on AWS::Scheduler::Schedule answered {got!r}"
    code, _ = _refusal(lambda: rg.get_group(Group=refused_name))
    assert code == "NotFoundException", f"the refused group should not exist; GetGroup gave {code!r}"

    # Legal neighbour: only the resource type differs, and the tagged schedule group shows the
    # tag filter itself matches a Scheduler resource.
    accepted_name = ctx.unique_name("sim2real-xsvc-rg-")
    rg.create_group(
        Name=accepted_name,
        ResourceQuery=_query("AWS::Scheduler::ScheduleGroup", label),
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=accepted_name), "NotFoundException"))

    budget = min(_MEMBERSHIP_DEADLINE_S, ctx.time_left() or _MEMBERSHIP_DEADLINE_S)
    deadline = time.monotonic() + budget
    while True:
        listed = _listed_arns(rg, accepted_name)
        if sg_arn in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == {sg_arn}, (
        f"the schedule-group-type group should list exactly the tagged schedule group; it lists "
        f"{len(listed)} resource(s), tagged group included: {sg_arn in listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
