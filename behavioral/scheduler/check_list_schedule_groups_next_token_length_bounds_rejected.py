"""list-schedule-groups-next-token-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schedule-groups-next-token-length-bounds-rejected"
GROUP = "pagination"
SERVICES = ["scheduler"]


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` from a refused ``call``; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the listing to be refused, it returned {reply!r}")


def _delete_group(scheduler, name: str):
    def _go() -> None:
        try:
            scheduler.delete_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _go


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListScheduleGroups takes a NextToken of 1 to 2048 characters: the token a page returns
    walks every group under a prefix, while an empty token and one of 2049 characters are refused.
    """
    scheduler = ctx.client("scheduler")
    lax = ctx.client("scheduler", config=Config(parameter_validation=False))

    prefix = ctx.unique_name("sim2real-ntok-")
    names = [f"{prefix}-{i}" for i in range(3)]
    for name in names:
        scheduler.create_schedule_group(
            Name=name, Tags=[{"Key": "sim2real", "Value": "scheduler-next-token"}]
        )
        ctx.on_cleanup(_delete_group(scheduler, name))

    first = scheduler.list_schedule_groups(NamePrefix=prefix, MaxResults=1)
    token = first["NextToken"]
    assert 1 <= len(token) <= 2048, f"the returned NextToken has {len(token)} characters"

    oversized = "t" * 2049
    got = _refused(lambda: lax.list_schedule_groups(
        NamePrefix=prefix, MaxResults=1, NextToken=oversized))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{oversized}' at 'nextToken' failed to satisfy "
        "constraint: Member must have length less than or equal to 2048",
    ), f"a 2049-character NextToken answered {got!r}"

    got = _refused(lambda: lax.list_schedule_groups(NamePrefix=prefix, MaxResults=1, NextToken=""))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '' at 'nextToken' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    ), f"an empty NextToken answered {got!r}"

    # The issued token still continues the walk after the refused calls.
    seen = [g["Name"] for g in first["ScheduleGroups"]]
    while token:
        page = scheduler.list_schedule_groups(NamePrefix=prefix, MaxResults=1, NextToken=token)
        seen.extend(g["Name"] for g in page["ScheduleGroups"])
        token = page.get("NextToken")
        assert len(seen) <= len(names), f"the walk returned more groups than exist: {seen!r}"
    assert sorted(seen) == names, f"paging by NextToken returned {seen!r}, expected {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
