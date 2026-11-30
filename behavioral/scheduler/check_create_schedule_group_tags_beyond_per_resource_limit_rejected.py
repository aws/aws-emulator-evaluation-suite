"""create-schedule-group-tags-beyond-per-resource-limit-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-group-tags-beyond-per-resource-limit-rejected"
GROUP = "tagging"
SERVICES = ["scheduler"]


def _refusal(call):
    """(code, message) the refused ``call`` returns; raises when the call is accepted."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {accepted!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_list(count: int) -> list:
    """The sim2real tag plus ``count - 1`` numbered tags."""
    return [{"Key": "sim2real", "Value": CHECK}] + [
        {"Key": f"t{i:03d}", "Value": f"v{i}"} for i in range(1, count)
    ]


def _refused_create(ctx, scheduler, raw, count: int):
    """Attempt a group with ``count`` tags; returns its name and the refusal."""
    name = ctx.unique_name("sim2real-tagcap-")
    refusal = _refusal(lambda: raw.create_schedule_group(Name=name, Tags=_tag_list(count)))
    # Registered after the attempt too, so a group a target wrongly creates is still removed.
    ctx.on_cleanup(
        _teardown(lambda: scheduler.delete_schedule_group(Name=name), "ResourceNotFoundException")
    )
    return name, refusal


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateScheduleGroup refuses 51 tags with the per-resource tag limit and 201 with the list
    length bound, creating neither group, while a group with 50 tags is created intact.
    """
    scheduler = ctx.client("scheduler")
    raw = ctx.client("scheduler", config=Config(parameter_validation=False))

    over_list, refusal = _refused_create(ctx, scheduler, raw, 201)
    # The refusal echoes the submitted list, each entry rendered as Tag(key=..., value=...).
    echoed = ", ".join(f"Tag(key={t['Key']}, value={t['Value']})" for t in _tag_list(201))
    expected = (
        f"1 validation error detected: Value '[{echoed}]' at 'tags' failed to satisfy "
        "constraint: Member must have length less than or equal to 200"
    )
    assert refusal == ("ValidationException", expected), (
        f"201 tags gave {refusal!r}, expected the list length bound"
    )

    over_cap, refusal = _refused_create(ctx, scheduler, raw, 51)
    expected_cap = (
        "ValidationException",
        "The request exceeds the maximum number of tags allowed per resource.",
    )
    assert refusal == expected_cap, f"51 tags gave {refusal!r}, expected {expected_cap!r}"

    for name in (over_list, over_cap):
        missing = _refusal(lambda n=name: scheduler.get_schedule_group(Name=n))
        assert missing == ("ResourceNotFoundException", f"Schedule group {name} does not exist."), (
            f"reading a refused group gave {missing!r}"
        )

    at_cap = ctx.unique_name("sim2real-tagcap-")
    arn = raw.create_schedule_group(Name=at_cap, Tags=_tag_list(50))["ScheduleGroupArn"]
    ctx.on_cleanup(
        _teardown(lambda: scheduler.delete_schedule_group(Name=at_cap), "ResourceNotFoundException")
    )
    stored = {t["Key"]: t["Value"] for t in scheduler.list_tags_for_resource(ResourceArn=arn)["Tags"]}
    wanted = {t["Key"]: t["Value"] for t in _tag_list(50)}
    assert stored == wanted, (
        f"the 50-tag group reads back {len(stored)} tags; missing {sorted(set(wanted) - set(stored))[:5]!r}"
    )
    state = scheduler.get_schedule_group(Name=at_cap)["State"]
    assert state == "ACTIVE", f"the 50-tag group is {state!r}, not ACTIVE"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
