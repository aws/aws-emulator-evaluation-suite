"""list-schedule-groups-name-prefix-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schedule-groups-name-prefix-length-bounds-rejected"
GROUP = "negative-classes"
SERVICES = ["scheduler"]

_NAME_MAX = 64


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _group_names(sch, prefix):
    """Every schedule group name ListScheduleGroups returns for ``prefix``, across all pages."""
    names = []
    for page in sch.get_paginator("list_schedule_groups").paginate(NamePrefix=prefix):
        names.extend(g["Name"] for g in page["ScheduleGroups"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListScheduleGroups filters by a NamePrefix of 1 to 64 characters, and refuses an empty
    or a 65-character prefix with validation errors naming namePrefix.
    """
    sch = ctx.client("scheduler")
    raw = ctx.client("scheduler", config=Config(parameter_validation=False))

    stem = ctx.unique_name("sim2real-np-")
    group = stem + "g" * (_NAME_MAX - len(stem))
    assert len(group) == _NAME_MAX, f"built a group name of {len(group)} characters"
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: sch.delete_schedule_group(Name=group))

    at_max = _group_names(sch, group)
    assert at_max == [group], f"a prefix equal to the 64-character name listed {at_max!r}"

    at_min = _group_names(sch, group[0])
    assert group in at_min, f"a one-character prefix did not list the group among {len(at_min)}"

    over = group + "g"
    got = _refusal(lambda: raw.list_schedule_groups(NamePrefix=over))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'namePrefix' failed to satisfy "
        "constraint: Member must have length less than or equal to 64",
    )
    assert got == want, f"a 65-character NamePrefix gave {got!r}, expected {want!r}"

    empty = _refusal(lambda: raw.list_schedule_groups(NamePrefix=""))
    want_empty = (
        "ValidationException",
        "2 validation errors detected: Value '' at 'namePrefix' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1; Value '' at "
        "'namePrefix' failed to satisfy constraint: Member must satisfy regular expression "
        "pattern: [0-9a-zA-Z-_.]+",
    )
    assert empty == want_empty, f"an empty NamePrefix gave {empty!r}, expected {want_empty!r}"

    still = _group_names(sch, group)
    assert still == [group], f"after the refusal the 64-character prefix listed {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
