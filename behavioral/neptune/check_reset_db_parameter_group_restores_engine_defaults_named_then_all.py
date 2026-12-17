"""reset-db-parameter-group-restores-engine-defaults-named-then-all."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reset-db-parameter-group-restores-engine-defaults-named-then-all"
GROUP = "parameter-groups"
SERVICES = ["neptune"]

_FAMILY = "neptune1.4"
_TIMEOUT = "neptune_query_timeout"
_CACHE = "neptune_result_cache"


def _error(fn) -> tuple:
    """(Code, Message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _values(nep, **kw) -> dict:
    """ParameterName -> (ParameterValue, Source) across every page of DescribeDBParameters."""
    out = {}
    for page in nep.get_paginator("describe_db_parameters").paginate(**kw):
        for p in page["Parameters"]:
            out[p["ParameterName"]] = (p.get("ParameterValue"), p.get("Source"))
    return out


def _settle(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; raise with the last result on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"never settled within {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def _drop(nep, name: str) -> None:
    try:
        nep.delete_db_parameter_group(DBParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ResetDBParameterGroup with one named parameter returns only that one to its engine default,
    leaving another user value in place; ResetAllParameters then clears every user value.
    """
    nep = ctx.client("neptune")
    name = ctx.unique_name("sim2real-nep-reset-").lower()
    missing = ctx.unique_name("sim2real-nep-reset-none-").lower()

    defaults = {}
    for page in nep.get_paginator("describe_engine_default_parameters").paginate(
            DBParameterGroupFamily=_FAMILY):
        for p in page["EngineDefaults"]["Parameters"]:
            defaults[p["ParameterName"]] = p.get("ParameterValue")
    assert _TIMEOUT in defaults and _CACHE in defaults, (
        f"engine defaults for {_FAMILY} name {sorted(defaults)!r}"
    )
    timeout_value = str(int(defaults[_TIMEOUT]) + 15000)
    cache_value = "0" if defaults[_CACHE] == "1" else "1"

    created = nep.create_db_parameter_group(
        DBParameterGroupName=name, DBParameterGroupFamily=_FAMILY,
        Description="sim2real reset to engine defaults",
        Tags=[{"Key": "sim2real", "Value": name}],
    )["DBParameterGroup"]
    ctx.on_cleanup(lambda: _drop(nep, name))
    assert created["DBParameterGroupName"] == name, f"created {created!r}"

    nep.modify_db_parameter_group(DBParameterGroupName=name, Parameters=[
        {"ParameterName": _TIMEOUT, "ParameterValue": timeout_value, "ApplyMethod": "pending-reboot"},
        {"ParameterName": _CACHE, "ParameterValue": cache_value, "ApplyMethod": "pending-reboot"},
    ])
    want = {_TIMEOUT: (timeout_value, "user"), _CACHE: (cache_value, "user")}
    user = _settle(lambda: _values(nep, DBParameterGroupName=name, Source="user"),
                   lambda r: r == want)
    assert user == want, f"user parameters read {user!r}, expected {want!r}"

    answer = nep.reset_db_parameter_group(
        DBParameterGroupName=name, ResetAllParameters=False,
        Parameters=[{"ParameterName": _TIMEOUT, "ApplyMethod": "pending-reboot"}],
    )
    assert answer["DBParameterGroupName"] == name, f"ResetDBParameterGroup answered {answer!r}"
    want = {_CACHE: (cache_value, "user")}
    user = _settle(lambda: _values(nep, DBParameterGroupName=name, Source="user"),
                   lambda r: r == want)
    assert user == want, f"after the named reset user parameters read {user!r}, expected {want!r}"
    every = _values(nep, DBParameterGroupName=name)
    assert every[_TIMEOUT] == (defaults[_TIMEOUT], "engine-default"), (
        f"{_TIMEOUT} reads {every[_TIMEOUT]!r}, engine default is {defaults[_TIMEOUT]!r}"
    )

    answer = nep.reset_db_parameter_group(DBParameterGroupName=name, ResetAllParameters=True)
    assert answer["DBParameterGroupName"] == name, f"ResetDBParameterGroup answered {answer!r}"
    user = _settle(lambda: _values(nep, DBParameterGroupName=name, Source="user"),
                   lambda r: r == {})
    assert user == {}, f"after resetting all, user parameters read {user!r}"
    every = _values(nep, DBParameterGroupName=name)
    got = {k: every[k] for k in (_TIMEOUT, _CACHE)}
    expected = {_TIMEOUT: (defaults[_TIMEOUT], "engine-default"),
                _CACHE: (defaults[_CACHE], "engine-default")}
    assert got == expected, f"after resetting all the parameters read {got!r}, expected {expected!r}"

    refused = _error(lambda: nep.reset_db_parameter_group(
        DBParameterGroupName=missing, ResetAllParameters=True))
    assert refused == ("DBParameterGroupNotFound", f"DBParameterGroup not found: {missing}"), (
        f"resetting a group that does not exist answered {refused!r}"
    )

    nep.delete_db_parameter_group(DBParameterGroupName=name)
    gone = _error(lambda: nep.reset_db_parameter_group(
        DBParameterGroupName=name, ResetAllParameters=True))
    assert gone == ("DBParameterGroupNotFound", f"DBParameterGroup not found: {name}"), (
        f"resetting the deleted group answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
