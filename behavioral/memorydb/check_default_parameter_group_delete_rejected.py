"""default-parameter-group-delete-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-parameter-group-delete-rejected"
GROUP = "parameter-groups"
SERVICES = ["memorydb"]

_FAMILY = "memorydb_valkey7"
_DEFAULT_GROUP = "default.memorydb-valkey7"
_NOT_AN_IDENTIFIER = (
    "The parameter ParameterGroupName is not a valid identifier. Identifiers must begin with a "
    "letter; must contain only ASCII letters, digits, and hyphens; and must not end with a hyphen "
    "or contain two consecutive hyphens."
)


def _code_and_message(call):
    """What a refused call answered; a call that goes through fails, quoting its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call went through instead of being refused: {answer!r}")


def _delete_own(m, group: str) -> None:
    try:
        m.delete_parameter_group(ParameterGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterGroupNotFoundFault":
            raise


def _until_gone(m, group: str, ctx):
    """Poll DescribeParameterGroups until ``group`` reads as not found; return that refusal."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        try:
            m.describe_parameter_groups(ParameterGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ParameterGroupNotFoundFault":
                return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted group still reads as present")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteParameterGroup refuses the family's default group, whose dotted name it rejects as an
    identifier, and the group stays readable; an own group of that family deletes and reads as gone.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/parametergroups.deleting.html
    """
    m = ctx.client("memorydb")
    own = ctx.unique_name("sim2real-pgdef-").lower()

    m.create_parameter_group(ParameterGroupName=own, Family=_FAMILY,
                             Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda g=own: _delete_own(m, g))

    got = _code_and_message(lambda: m.delete_parameter_group(ParameterGroupName=_DEFAULT_GROUP))
    assert got == ("InvalidParameterValueException", _NOT_AN_IDENTIFIER), f"deleting the default group gave {got!r}"

    still = m.describe_parameter_groups(ParameterGroupName=_DEFAULT_GROUP)["ParameterGroups"]
    assert [(g["Name"], g["Family"]) for g in still] == [(_DEFAULT_GROUP, _FAMILY)], (
        f"the default group reads {still!r} after the refused delete"
    )

    deleted = m.delete_parameter_group(ParameterGroupName=own)["ParameterGroup"]
    assert deleted["Name"] == own, f"the own group's delete returned {deleted!r}"
    gone = _until_gone(m, own, ctx)
    assert gone == ("ParameterGroupNotFoundFault", "Parameter Group not found."), (
        f"describing the deleted own group gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
