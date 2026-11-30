"""list-schedule-groups-max-results-out-of-range-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schedule-groups-max-results-out-of-range-rejected"
GROUP = "pagination"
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


def _names(page) -> list:
    return [g["Name"] for g in page["ScheduleGroups"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListScheduleGroups refuses MaxResults 0 and 101, while 1 pages one group at a time
    and 100 returns every group under the prefix in one page.
    """
    scheduler = ctx.client("scheduler")
    raw = ctx.client("scheduler", config=Config(parameter_validation=False))

    prefix = ctx.unique_name("sim2real-lsgmax-")
    own = sorted(f"{prefix}-{suffix}" for suffix in ("a", "b"))
    for name in own:
        scheduler.create_schedule_group(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(
            _teardown(
                lambda n=name: scheduler.delete_schedule_group(Name=n), "ResourceNotFoundException"
            )
        )

    first = raw.list_schedule_groups(NamePrefix=prefix, MaxResults=1)
    assert len(_names(first)) == 1 and first.get("NextToken"), (
        f"MaxResults=1 returned {_names(first)!r} with NextToken present={bool(first.get('NextToken'))}"
    )
    rest = raw.list_schedule_groups(NamePrefix=prefix, MaxResults=1, NextToken=first["NextToken"])
    paged = sorted(_names(first) + _names(rest))
    assert paged == own, f"two pages of one held {paged!r}, expected {own!r}"

    whole = raw.list_schedule_groups(NamePrefix=prefix, MaxResults=100)
    assert sorted(_names(whole)) == own and "NextToken" not in whole, (
        f"MaxResults=100 returned {_names(whole)!r}, NextToken present={'NextToken' in whole}"
    )

    for value, bound in ((101, "less than or equal to 100"), (0, "greater than or equal to 1")):
        code, message = _refusal(
            lambda v=value: raw.list_schedule_groups(NamePrefix=prefix, MaxResults=v)
        )
        expected = (
            f"1 validation error detected: Value '{value}' at 'maxResults' failed to satisfy "
            f"constraint: Member must have value {bound}"
        )
        assert (code, message) == ("ValidationException", expected), (
            f"MaxResults={value} gave {(code, message)!r}, expected {('ValidationException', expected)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
