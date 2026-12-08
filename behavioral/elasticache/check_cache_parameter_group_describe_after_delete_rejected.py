"""cache-parameter-group-describe-after-delete-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-parameter-group-describe-after-delete-rejected"
GROUP = "parameter-group"
SERVICES = ["elasticache"]

_FAMILY = "redis7"
_NOT_FOUND = "CacheParameterGroupNotFound"


def _graded(exc, name):
    """(HTTP status, code, message) of a refusal, the run-unique group name masked as <name>."""
    err = exc.response["Error"]
    return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"],
            (err.get("Message") or "").replace(name, "<name>"))


def _refusal(fn, name):
    """The graded refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return _graded(exc, name)
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _user_value(ec, name, parameter):
    pages = ec.get_paginator("describe_cache_parameters").paginate(
        CacheParameterGroupName=name, Source="user")
    return [p.get("ParameterValue") for page in pages for p in page["Parameters"]
            if p["ParameterName"] == parameter]


def _drop_group(ec, name):
    def undo() -> None:
        try:
            ec.delete_cache_parameter_group(CacheParameterGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_FOUND:
                raise
    return undo


def _listed_names(ec) -> set:
    pages = ec.get_paginator("describe_cache_parameter_groups").paginate()
    return {g["CacheParameterGroupName"] for p in pages for g in p["CacheParameterGroups"]}


def _refused_once_gone(ec, name, budget_s=60.0):
    """Poll a by-name read until it stops returning the group, then hand back its refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = ec.describe_cache_parameter_groups(CacheParameterGroupName=name)
        except ClientError as exc:
            return _graded(exc, name)
        if time.monotonic() > deadline:
            raise AssertionError(
                f"a by-name read still answered {len(got['CacheParameterGroups'])} group(s) "
                f"{budget_s}s after the delete"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a cache parameter group is deleted, reading it by name is refused with 404
    CacheParameterGroupNotFound, the modify it accepted while live is refused too, and the freed
    name can be reused."""
    ec = ctx.client("elasticache")
    name = ctx.unique_name("sim2real-pgdel-")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    created = ec.create_cache_parameter_group(
        CacheParameterGroupName=name, CacheParameterGroupFamily=_FAMILY,
        Description="first incarnation", Tags=tags_,
    )["CacheParameterGroup"]
    ctx.on_cleanup(_drop_group(ec, name))
    arn = created.get("ARN", "")
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:\d{{12}}:parametergroup:{re.escape(name)}",
        arn,
    ), f"CreateCacheParameterGroup returned an ARN of unexpected shape: {arn!r}"

    # Positive control: the by-name read answers the group as created.
    live = ec.describe_cache_parameter_groups(CacheParameterGroupName=name)["CacheParameterGroups"]
    assert [(g["CacheParameterGroupName"], g["CacheParameterGroupFamily"], g["Description"])
            for g in live] == [(name, _FAMILY, "first incarnation")], (
        f"the by-name read of the live group answered {live!r}"
    )

    change = [{"ParameterName": "maxmemory-policy", "ParameterValue": "allkeys-lfu"}]
    # Positive control: the same modify the deleted group refuses is accepted while it is live.
    ec.modify_cache_parameter_group(CacheParameterGroupName=name, ParameterNameValues=change)
    assert _user_value(ec, name, "maxmemory-policy") == ["allkeys-lfu"], (
        "the live group's user-set maxmemory-policy did not read back as allkeys-lfu"
    )

    ec.delete_cache_parameter_group(CacheParameterGroupName=name)

    got = _refused_once_gone(ec, name)
    assert got == (404, _NOT_FOUND, "CacheParameterGroup <name> not found."), (
        f"a by-name read of the deleted group answered {got!r}"
    )
    assert name not in _listed_names(ec), "the deleted group is still in the unfiltered listing"

    dead = _refusal(lambda: ec.modify_cache_parameter_group(
        CacheParameterGroupName=name, ParameterNameValues=change,
    ), name)
    assert dead == (404, _NOT_FOUND, "CacheParameterGroup not found: <name>"), (
        f"modifying the deleted group answered {dead!r}"
    )

    # The name is free again: a second group under it reads back with its own description.
    ec.create_cache_parameter_group(
        CacheParameterGroupName=name, CacheParameterGroupFamily=_FAMILY,
        Description="second incarnation", Tags=tags_,
    )
    ctx.on_cleanup(_drop_group(ec, name))
    again = ec.describe_cache_parameter_groups(CacheParameterGroupName=name)["CacheParameterGroups"]
    assert [g["Description"] for g in again] == ["second incarnation"], (
        f"the recreated group read back as {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
