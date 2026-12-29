"""parameter-group-name-characters-outside-letters-digits-hyphens-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-group-name-characters-outside-letters-digits-hyphens-rejected"
GROUP = "parameter-groups"
SERVICES = ["memorydb"]

_FAMILY = "memorydb_valkey7"
_IDENTIFIER_RULE = (
    "The parameter ParameterGroupName is not a valid identifier. Identifiers must begin with a "
    "letter; must contain only ASCII letters, digits, and hyphens; and must not end with a hyphen "
    "or contain two consecutive hyphens."
)


def _refused_with(call):
    """Return (code, message) of a refused call; an accepted call fails with what it returned."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal but the call returned {reply!r}")


def _group_names(m) -> set:
    seen = set()
    for page in m.get_paginator("describe_parameter_groups").paginate():
        seen.update(g["Name"] for g in page["ParameterGroups"])
    return seen


def _delete_group(m, group: str) -> None:
    try:
        m.delete_parameter_group(ParameterGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterGroupNotFoundFault":
            raise


def _delete_if_present(m, group: str) -> None:
    """A refused name cannot be deleted by name; only one a faulty create made needs removing."""
    if group in _group_names(m):
        m.delete_parameter_group(ParameterGroupName=group)


def _listed_with(m, group: str, ctx) -> set:
    """Poll the listing until ``group`` appears in it; return the names of that listing."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        names = _group_names(m)
        if group in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError("the accepted parameter group never appeared in DescribeParameterGroups")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateParameterGroup accepts a name of ASCII letters, digits and single hyphens, and refuses
    one holding an underscore, a period, a space or a non-ASCII letter without creating it.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/parametergroups.creating.html
    """
    m = ctx.client("memorydb")
    stem = ctx.unique_name("sim2real-pgchar-").lower()
    mixed = stem + "-v7-2b"

    made = m.create_parameter_group(ParameterGroupName=mixed, Family=_FAMILY,
                                    Tags=[{"Key": "sim2real", "Value": CHECK}])["ParameterGroup"]
    ctx.on_cleanup(lambda g=mixed: _delete_group(m, g))
    assert made["Name"] == mixed, f"a letters-digits-hyphens name was created as {made['Name']!r}"

    bad = {
        "underscore": stem + "_x",
        "period": stem + ".x",
        "space": stem + " x",
        "non-ascii": stem + "é",
    }
    for label, name in bad.items():
        ctx.on_cleanup(lambda g=name: _delete_if_present(m, g))
        got = _refused_with(
            lambda g=name: m.create_parameter_group(ParameterGroupName=g, Family=_FAMILY))
        assert got == ("InvalidParameterValueException", _IDENTIFIER_RULE), (
            f"a name with a {label} character gave {got!r}"
        )

    listed = _listed_with(m, mixed, ctx)
    leaked = sorted(label for label, name in bad.items() if name in listed)
    assert leaked == [], f"refused names listed by DescribeParameterGroups: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
