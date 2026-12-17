"""reset-all-parameters-with-parameter-list-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reset-all-parameters-with-parameter-list-rejected"
GROUP = "parameter-groups"
SERVICES = ["elasticache"]

_FAMILY = "redis7"
_PARAM = "maxmemory-policy"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _value(ec, group: str) -> str | None:
    """The group's current value of the parameter under test, read across every page."""
    pages = ec.get_paginator("describe_cache_parameters").paginate(CacheParameterGroupName=group)
    for page in pages:
        for param in page["Parameters"]:
            if param["ParameterName"] == _PARAM:
                return param.get("ParameterValue")
    raise AssertionError(f"parameter group {group} lists no {_PARAM} parameter")


def _settled_value(ec, group: str, want: str) -> str | None:
    """Poll the parameter for up to 60 s until it reads ``want``; return the last read."""
    deadline = time.monotonic() + 60.0
    while True:
        value = _value(ec, group)
        if value == want or time.monotonic() > deadline:
            return value
        time.sleep(2.0)


def _delete_group(ec, name: str) -> None:
    try:
        ec.delete_cache_parameter_group(CacheParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheParameterGroupNotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ResetCacheParameterGroup refuses ResetAllParameters together with a parameter list and
    leaves the modified value in place, while the same reset without ResetAllParameters restores
    the family default.
    """
    ec = ctx.client("elasticache")
    name = ctx.unique_name("sim2real-ecreset-")

    default = _value(ec, f"default.{_FAMILY}")
    chosen = "allkeys-lfu" if default != "allkeys-lfu" else "allkeys-lru"

    created = ec.create_cache_parameter_group(
        CacheParameterGroupName=name,
        CacheParameterGroupFamily=_FAMILY,
        Description="sim2real reset combination",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CacheParameterGroup"]
    ctx.on_cleanup(lambda: _delete_group(ec, name))
    assert created["CacheParameterGroupName"] == name, f"created group answered {created!r}"
    assert _value(ec, name) == default, (
        f"a new {_FAMILY} group starts with {_PARAM}={_value(ec, name)!r}, default is {default!r}"
    )

    ec.modify_cache_parameter_group(
        CacheParameterGroupName=name,
        ParameterNameValues=[{"ParameterName": _PARAM, "ParameterValue": chosen}],
    )
    current = _settled_value(ec, name, chosen)
    assert current == chosen, f"after the modify {_PARAM} reads {current!r}, not {chosen!r}"

    refused = _refusal(lambda: ec.reset_cache_parameter_group(
        CacheParameterGroupName=name,
        ResetAllParameters=True,
        ParameterNameValues=[{"ParameterName": _PARAM}],
    ))
    assert refused == (
        "InvalidParameterCombination",
        "May not specify both ResetAllParameters and a list of parameters to reset.",
    ), f"the combined reset was answered {refused!r}"
    after = _value(ec, name)
    assert after == chosen, f"the refused reset still changed {_PARAM} to {after!r}"

    ec.reset_cache_parameter_group(
        CacheParameterGroupName=name, ParameterNameValues=[{"ParameterName": _PARAM}]
    )
    reset_one = _settled_value(ec, name, default)
    assert reset_one == default, (
        f"resetting {_PARAM} by name left {reset_one!r}, the default is {default!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
