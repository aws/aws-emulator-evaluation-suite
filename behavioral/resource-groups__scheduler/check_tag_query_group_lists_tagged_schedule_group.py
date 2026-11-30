"""tag-query-group-lists-tagged-schedule-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-query-group-lists-tagged-schedule-group"
GROUP = "resource-membership"
SERVICES = ["resource-groups", "scheduler"]

_TYPE = "AWS::Scheduler::ScheduleGroup"
_KEY = "sim2real-app"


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


def _poll(read, done, what: str, budget_s: float = 180.0):
    """``read()`` until ``done(value)``; raises naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _members(rg, group: str) -> set:
    pages = rg.get_paginator("list_group_resources").paginate(Group=group)
    return {
        (r["Identifier"]["ResourceArn"], r["Identifier"]["ResourceType"])
        for page in pages
        for r in page["Resources"]
    }


def _search(rg, values: list) -> set:
    """ARNs of schedule groups an ad-hoc tag search finds for any of ``values``."""
    query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps(
            {"ResourceTypeFilters": [_TYPE], "TagFilters": [{"Key": _KEY, "Values": values}]}
        ),
    }
    pages = rg.get_paginator("search_resources").paginate(ResourceQuery=query)
    return {i["ResourceArn"] for page in pages for i in page["ResourceIdentifiers"]}


def _schedule_group(ctx, sched, app: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-sg-")
    arn = sched.create_schedule_group(
        Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _KEY, "Value": app}]
    )["ScheduleGroupArn"]
    ctx.on_cleanup(
        _teardown(lambda n=name: sched.delete_schedule_group(Name=n), "ResourceNotFoundException")
    )
    return arn


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tag-based group whose query names the schedule group type lists exactly the schedule
    group carrying its tag value, and not one tagged with another value.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    rg = ctx.client("resource-groups")
    sched = ctx.client("scheduler")
    app = ctx.unique_name("app-")
    other = ctx.unique_name("app-")

    member_arn = _schedule_group(ctx, sched, app)
    outsider_arn = _schedule_group(ctx, sched, other)

    group = ctx.unique_name("sim2real-xsvc-rg-")
    query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps(
            {"ResourceTypeFilters": [_TYPE], "TagFilters": [{"Key": _KEY, "Values": [app]}]}
        ),
    }
    rg.create_group(Name=group, ResourceQuery=query, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=group), "NotFoundException"))

    # Both groups indexed under their tags is the barrier before the outsider's absence counts.
    _poll(
        lambda: _search(rg, [app, other]),
        lambda found: {member_arn, outsider_arn} <= found,
        "a tag search finding both schedule groups",
    )
    members = _poll(
        lambda: _members(rg, group),
        lambda m: (member_arn, _TYPE) in m,
        "the tagged schedule group appearing in ListGroupResources",
    )
    assert members == {(member_arn, _TYPE)}, (
        f"the group should list only the schedule group tagged {_KEY}={app}; it lists "
        f"{len(members)} resource(s), outsider included: {any(a == outsider_arn for a, _ in members)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
