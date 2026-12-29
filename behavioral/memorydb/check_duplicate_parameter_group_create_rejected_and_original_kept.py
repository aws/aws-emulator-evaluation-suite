"""duplicate-parameter-group-create-rejected-and-original-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duplicate-parameter-group-create-rejected-and-original-kept"
GROUP = "parameter-groups"
SERVICES = ["memorydb"]

_FIRST_FAMILY = "memorydb_valkey7"
_SECOND_FAMILY = "memorydb_redis7"


def _refusal_of(call):
    """(code, message) of a refused call; success is a failure naming the response."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded but should have been refused: {out!r}")


def _drop(m, group: str) -> None:
    try:
        m.delete_parameter_group(ParameterGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterGroupNotFoundFault":
            raise


def _value_of(m, group: str, parameter: str):
    for page in m.get_paginator("describe_parameters").paginate(ParameterGroupName=group):
        for p in page["Parameters"]:
            if p["Name"] == parameter:
                return p.get("Value")
    raise AssertionError(f"parameter {parameter!r} is not in the group's parameters")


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


def _await_value(m, group: str, parameter: str, want: str, ctx) -> None:
    """Poll until ``parameter`` of ``group`` reads ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        now = _value_of(m, group, parameter)
        if now == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{parameter} still reads {now!r} after it was set to {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateParameterGroup refuses a taken name as ParameterGroupAlreadyExistsFault, leaving
    the first group's family, description and edited value; once deleted, the name is free again.

    Reference: https://docs.aws.amazon.com/memorydb/latest/APIReference/API_CreateParameterGroup.html
    """
    m = ctx.client("memorydb")
    name = ctx.unique_name("sim2real-pgdup-").lower()
    first_desc = "first group under this name"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    m.create_parameter_group(ParameterGroupName=name, Family=_FIRST_FAMILY,
                             Description=first_desc, Tags=tag)
    ctx.on_cleanup(lambda g=name: _drop(m, g))
    default_policy = _value_of(m, name, "maxmemory-policy")
    edited = "allkeys-lfu" if default_policy != "allkeys-lfu" else "volatile-ttl"
    m.update_parameter_group(ParameterGroupName=name, ParameterNameValues=[
        {"ParameterName": "maxmemory-policy", "ParameterValue": edited}])
    _await_value(m, name, "maxmemory-policy", edited, ctx)

    got = _refusal_of(lambda: m.create_parameter_group(
        ParameterGroupName=name, Family=_SECOND_FAMILY, Description="second attempt", Tags=tag))
    assert got == ("ParameterGroupAlreadyExistsFault", "Parameter Group already exists."), (
        f"re-creating a taken name gave {got!r}"
    )

    kept = m.describe_parameter_groups(ParameterGroupName=name)["ParameterGroups"]
    assert [(g["Name"], g["Family"], g["Description"]) for g in kept] == [
        (name, _FIRST_FAMILY, first_desc)
    ], f"after the refused re-create the group reads {kept!r}"
    kept_policy = _value_of(m, name, "maxmemory-policy")
    assert kept_policy == edited, (
        f"maxmemory-policy reads {kept_policy!r} after the refused re-create, not {edited!r}"
    )

    m.delete_parameter_group(ParameterGroupName=name)
    gone = _until_gone(m, name, ctx)
    assert gone == ("ParameterGroupNotFoundFault", "Parameter Group not found."), (
        f"describing the deleted group gave {gone!r}"
    )

    again = m.create_parameter_group(ParameterGroupName=name, Family=_SECOND_FAMILY,
                                     Description="second attempt", Tags=tag)["ParameterGroup"]
    assert (again["Name"], again["Family"]) == (name, _SECOND_FAMILY), (
        f"re-creating the freed name returned {again!r}"
    )
    fresh_policy = _value_of(m, name, "maxmemory-policy")
    assert fresh_policy != edited, (
        f"the re-created group inherited the deleted group's maxmemory-policy {fresh_policy!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
