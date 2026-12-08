"""snapshot-schedule-create-members-round-trip-through-describe."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-schedule-create-members-round-trip-through-describe"
GROUP = "snapshot-schedule"
SERVICES = ["redshift"]

# Two daily UTC snapshot times in the three-field snapshot cron form.
_DEFINITIONS = ["cron(20 4 *)", "cron(40 16 *)"]
# Sent so the create carries every member it accepts; neither the create response nor the
# describe returns NextInvocations for a schedule with no associated cluster, so it is not graded.
_REQUESTED = 5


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


def _own_schedules_by_tag(rs, key: str, value: str) -> list[str]:
    ids: list[str] = []
    marker = None
    while True:
        kwargs = {"TagKeys": [key], "TagValues": [value]}
        if marker:
            kwargs["Marker"] = marker
        page = rs.describe_snapshot_schedules(**kwargs)
        ids.extend(s["ScheduleIdentifier"] for s in page["SnapshotSchedules"])
        marker = page.get("Marker")
        if not marker:
            return ids


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A snapshot schedule reads back every member its create set, and a tag key and value
    filter lists it only under the value it carries.
    """
    rs = ctx.client("redshift")
    schedule_id = ctx.unique_name("sim2real-rs-snapsched-")
    marker_value = ctx.unique_name("mark-")
    tag_list = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "lookup", "Value": marker_value},
    ]
    description = "two daily snapshot times"

    created = rs.create_snapshot_schedule(
        ScheduleIdentifier=schedule_id,
        ScheduleDefinitions=_DEFINITIONS,
        ScheduleDescription=description,
        Tags=tag_list,
        NextInvocations=_REQUESTED,
    )
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_snapshot_schedule(ScheduleIdentifier=schedule_id),
        "SnapshotScheduleNotFound",
    ))
    assert created["ScheduleIdentifier"] == schedule_id, (
        f"create echoed identifier {created['ScheduleIdentifier']!r}, expected the one sent"
    )
    assert created["ScheduleDefinitions"] == _DEFINITIONS, (
        f"create echoed definitions {created['ScheduleDefinitions']!r}, expected {_DEFINITIONS!r}"
    )

    described = rs.describe_snapshot_schedules(ScheduleIdentifier=schedule_id)["SnapshotSchedules"]
    assert len(described) == 1, f"describe by identifier returned {len(described)} schedules"
    got = described[0]
    checks = {
        "ScheduleIdentifier": (got["ScheduleIdentifier"], schedule_id),
        "ScheduleDefinitions": (got["ScheduleDefinitions"], _DEFINITIONS),
        "ScheduleDescription": (got.get("ScheduleDescription"), description),
        "Tags": (
            {t["Key"]: t["Value"] for t in got["Tags"]},
            {t["Key"]: t["Value"] for t in tag_list},
        ),
        "AssociatedClusterCount": (got.get("AssociatedClusterCount"), 0),
    }
    drift = {k: v for k, v in checks.items() if v[0] != v[1]}
    assert not drift, f"members read back differently from the create (got, sent): {drift!r}"

    by_tag = _own_schedules_by_tag(rs, "lookup", marker_value)
    assert by_tag == [schedule_id], (
        f"filtering by the schedule's unique tag value returned {len(by_tag)} schedule(s), "
        f"own schedule included: {schedule_id in by_tag}"
    )
    other = _own_schedules_by_tag(rs, "lookup", ctx.unique_name("mark-"))
    assert schedule_id not in other, "a tag-value filter the schedule does not carry listed it"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
