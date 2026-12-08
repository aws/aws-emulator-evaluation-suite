"""snapshot-schedule-six-field-cron-definition-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-schedule-six-field-cron-definition-rejected"
GROUP = "snapshot-schedule"
SERVICES = ["redshift"]

_GOOD = "cron(10 6 *)"
_SIX_FIELDS = "cron(30 18 * * ? *)"
_FIXED = "cron(30 18 *)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A snapshot schedule cron takes three fields: one six-field definition beside a valid one
    refuses the whole create, naming only that definition, and its three-field form is accepted.
    """
    rs = ctx.client("redshift")
    schedule_id = ctx.unique_name("sim2real-rs-sixcron-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    def create(definitions):
        return rs.create_snapshot_schedule(
            ScheduleIdentifier=schedule_id,
            ScheduleDefinitions=definitions,
            Tags=tag_list,
        )

    ctx.on_cleanup(_teardown(
        lambda: rs.delete_snapshot_schedule(ScheduleIdentifier=schedule_id),
        "SnapshotScheduleNotFound",
    ))
    got = _refusal(lambda: create([_GOOD, _SIX_FIELDS]))
    want = (
        "InvalidSchedule",
        f"Schedule definitions failed validation: [Definition {_SIX_FIELDS} failed due to Invalid "
        f"field count 6 provided. Expecting 3 fields in definition {_SIX_FIELDS}]",
    )
    assert got == want, f"a six-field cron definition was answered {got!r}, expected {want!r}"

    after_refusal = rs.describe_snapshot_schedules(ScheduleIdentifier=schedule_id)["SnapshotSchedules"]
    assert after_refusal == [], (
        f"the refused create left {len(after_refusal)} schedule(s) under its identifier"
    )

    created = create([_GOOD, _FIXED])
    assert created["ScheduleDefinitions"] == [_GOOD, _FIXED], (
        f"the three-field create stored {created['ScheduleDefinitions']!r}"
    )
    listed = rs.describe_snapshot_schedules(ScheduleIdentifier=schedule_id)["SnapshotSchedules"]
    defs = [s["ScheduleDefinitions"] for s in listed]
    assert defs == [[_GOOD, _FIXED]], (
        f"after the three-field create describe listed definitions {defs!r}, "
        f"expected {[[_GOOD, _FIXED]]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
