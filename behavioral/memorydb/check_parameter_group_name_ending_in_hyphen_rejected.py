"""parameter-group-name-ending-in-hyphen-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-group-name-ending-in-hyphen-rejected"
GROUP = "parameter-groups"
SERVICES = ["memorydb"]

_FAMILY = "memorydb_valkey7"
_INVALID_NAME = (
    "The parameter ParameterGroupName is not a valid identifier. Identifiers must begin with a "
    "letter; must contain only ASCII letters, digits, and hyphens; and must not end with a hyphen "
    "or contain two consecutive hyphens."
)


def _refusal(call):
    """The (code, message) pair a refused call carries; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _remove_group(m, group: str) -> None:
    try:
        m.delete_parameter_group(ParameterGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterGroupNotFoundFault":
            raise


def _remove_if_listed(m, group: str) -> None:
    """Delete ``group`` only if a refused create somehow made it; the name itself is invalid."""
    if group in _listed_names(m):
        m.delete_parameter_group(ParameterGroupName=group)


def _listed_names(m) -> set:
    names = set()
    for page in m.get_paginator("describe_parameter_groups").paginate():
        names.update(g["Name"] for g in page["ParameterGroups"])
    return names


def _listed_with(m, group: str, ctx) -> set:
    """Poll the listing until ``group`` appears in it; return the names of that listing."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        names = _listed_names(m)
        if group in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError("the accepted parameter group never appeared in DescribeParameterGroups")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateParameterGroup refuses a name whose last character is a hyphen and creates nothing,
    while the same name without the trailing hyphen is accepted and listed.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/parametergroups.creating.html
    """
    m = ctx.client("memorydb")
    stem = ctx.unique_name("sim2real-pgtail-").lower()
    trailing = stem + "-"

    made = m.create_parameter_group(ParameterGroupName=stem, Family=_FAMILY,
                                    Tags=[{"Key": "sim2real", "Value": CHECK}])["ParameterGroup"]
    ctx.on_cleanup(lambda g=stem: _remove_group(m, g))
    assert made["Name"] == stem, f"the hyphen-free name was created as {made['Name']!r}"
    assert made["Family"] == _FAMILY, f"the accepted group reports family {made['Family']!r}"

    ctx.on_cleanup(lambda g=trailing: _remove_if_listed(m, g))
    got = _refusal(lambda: m.create_parameter_group(ParameterGroupName=trailing, Family=_FAMILY))
    assert got == ("InvalidParameterValueException", _INVALID_NAME), f"a trailing-hyphen name gave {got!r}"

    listed = _listed_with(m, stem, ctx)
    assert trailing not in listed, "the refused trailing-hyphen name appears in DescribeParameterGroups"
    looked_up = _refusal(lambda: m.describe_parameter_groups(ParameterGroupName=trailing))
    assert looked_up == ("InvalidParameterValueException", _INVALID_NAME), f"describing the refused name gave {looked_up!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
