"""reset-db-parameter-group-twenty-one-named-parameters-restores-engine-values."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reset-db-parameter-group-twenty-one-named-parameters-restores-engine-values"
GROUP = "parameter-groups"
SERVICES = ["rds"]

_FAMILY = "mysql8.0"
_BOUNDS = re.compile(r"^(\d+)-(\d+)$")


def _remove_group(rds, group):
    try:
        rds.delete_db_parameter_group(DBParameterGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


def _parameters(rds, group, **filters):
    pager = rds.get_paginator("describe_db_parameters")
    return [p for page in pager.paginate(DBParameterGroupName=group, **filters)
            for p in page["Parameters"]]


def _overridable(params):
    """Name, low bound and engine value of each dynamic integer parameter that has a range."""
    rows = []
    for p in params:
        m = _BOUNDS.match(p.get("AllowedValues", ""))
        if not (m and p.get("IsModifiable") and p.get("ApplyType") == "dynamic"
                and p.get("DataType") == "integer"):
            continue
        lo, hi = int(m.group(1)), int(m.group(2))
        if hi > lo:
            rows.append((p["ParameterName"], lo, p.get("ParameterValue")))
    return sorted(rows)


def _user_set(rds, group):
    return {p["ParameterName"]: p.get("ParameterValue")
            for p in _parameters(rds, group, Source="user")}


def _until_equal(read, expected, *, budget_s=120.0):
    """Re-read until ``read()`` equals ``expected``; raise with the last value otherwise."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if value == expected:
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"expected {expected!r}, last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ResetDBParameterGroup naming 21 parameters in one request returns each of them to its engine
    value, while an override the request does not name stays in place.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ResetDBParameterGroup.html
    """
    rds = ctx.client("rds")
    group = ctx.unique_name("sim2real-pgreset-")
    out = rds.create_db_parameter_group(
        DBParameterGroupName=group,
        DBParameterGroupFamily=_FAMILY,
        Description="sim2real named reset",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _remove_group(rds, g))
    arn = out["DBParameterGroup"]["DBParameterGroupArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:rds:{ctx.region}:{ctx.account}:pg:{group}", arn), (
        f"group ARN has an unexpected shape: {arn!r}")

    rows = _overridable(_parameters(rds, group))[:22]
    assert len(rows) == 22, f"{_FAMILY} offers only {len(rows)} dynamic integer parameters"
    engine = {n: value for n, _lo, value in rows}
    overrides = [
        {"ParameterName": n, "ApplyMethod": "immediate",
         "ParameterValue": str(lo) if value != str(lo) else str(lo + 1)}
        for n, lo, value in rows
    ]
    rds.modify_db_parameter_group(DBParameterGroupName=group, Parameters=overrides[:20])
    rds.modify_db_parameter_group(DBParameterGroupName=group, Parameters=overrides[20:])
    all_set = {o["ParameterName"]: o["ParameterValue"] for o in overrides}
    _until_equal(lambda: _user_set(rds, group), all_set)

    named = [{"ParameterName": o["ParameterName"], "ApplyMethod": "immediate"}
             for o in overrides[:21]]
    done = rds.reset_db_parameter_group(
        DBParameterGroupName=group, ResetAllParameters=False, Parameters=named)
    assert done["DBParameterGroupName"] == group, f"reset answered {done!r}"

    kept = overrides[21]["ParameterName"]
    _until_equal(lambda: _user_set(rds, group), {kept: all_set[kept]})

    after = {p["ParameterName"]: p for p in _parameters(rds, group)}
    drift = {n["ParameterName"]: after[n["ParameterName"]].get("ParameterValue")
             for n in named
             if after[n["ParameterName"]].get("ParameterValue") != engine[n["ParameterName"]]}
    assert drift == {}, f"reset parameters do not read their engine values: {drift!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
