"""list-tags-for-resource-arn-over-1011-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-resource-arn-over-1011-chars-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

def _teardown(undo, *not_found: str):
    """Cleanup that returns only on the resource's own not-found codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_group(sch, name: str) -> None:
    """Delete the group, then wait for GetScheduleGroup to stop finding it."""
    sch.delete_schedule_group(Name=name)
    for _ in range(30):
        try:
            sch.get_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"group {name!r} was still readable after DeleteScheduleGroup")


def _answer(call):
    """``(code, message)`` the call raised; a success fails the check, quoting what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"ListTagsForResource was expected to fail but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource returns a live group's tags, looks up a 1011-character ARN as a resource,
    and refuses a 1012-character ARN with a length constraint error before any lookup.
    """
    sch = ctx.client("scheduler")

    group = ctx.unique_name("sim2real-sched-ltarn-")
    group_arn = sch.create_schedule_group(
        Name=group,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "probe", "Value": "arn-length"}],
    )["ScheduleGroupArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_group(sch, group), "ResourceNotFoundException"))

    listed = sch.list_tags_for_resource(ResourceArn=group_arn)["Tags"]
    pairs = sorted((t["Key"], t["Value"]) for t in listed)
    assert pairs == [("probe", "arn-length"), ("sim2real", CHECK)], (
        f"the live group's tags read back as {pairs!r}"
    )

    prefix = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule-group/"
    at_limit = prefix + "a" * (1011 - len(prefix))
    over_limit = at_limit + "a"
    assert (len(at_limit), len(over_limit)) == (1011, 1012), "ARN lengths were built wrong"

    looked_up = _answer(lambda: sch.list_tags_for_resource(ResourceArn=at_limit))
    long_group = at_limit[len(prefix):]
    assert looked_up == ("ResourceNotFoundException", f"Schedule group {long_group} does not exist."), (
        f"a 1011-character ARN answered {looked_up!r}"
    )

    refused = _answer(lambda: sch.list_tags_for_resource(ResourceArn=over_limit))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over_limit}' at 'resourceArn' failed to satisfy "
        "constraint: Member must have length less than or equal to 1011",
    )
    assert refused == expected, (
        f"a 1012-character ARN answered {refused[0]!r}: {refused[1][-160:]!r}"
    )

    again = sorted((t["Key"], t["Value"]) for t in sch.list_tags_for_resource(ResourceArn=group_arn)["Tags"])
    assert again == pairs, f"the live group's tags changed to {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
