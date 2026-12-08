"""modify-db-parameter-group-one-out-of-range-value-rejected-applies-none."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-db-parameter-group-one-out-of-range-value-rejected-applies-none"
GROUP = "parameter-groups"
SERVICES = ["rds"]

_FAMILY = "mysql8.0"
_INTERVAL = re.compile(r"^(\d+)-(\d+)$")


def _code_and_message(fn):
    """What ``fn`` is refused with, as (code, message); an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused, it returned {answer!r}")


def _cleanup_group(rds, group):
    try:
        rds.delete_db_parameter_group(DBParameterGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


def _listing(rds, group, **filters):
    pager = rds.get_paginator("describe_db_parameters")
    return [p for page in pager.paginate(DBParameterGroupName=group, **filters)
            for p in page["Parameters"]]


def _ranged(params):
    """Sorted (name, low, high, engine value) of dynamic integer parameters with a range."""
    found = []
    for p in params:
        iv = _INTERVAL.match(p.get("AllowedValues", ""))
        if iv and p.get("IsModifiable") and p.get("ApplyType") == "dynamic" \
                and p.get("DataType") == "integer":
            lo, hi = int(iv.group(1)), int(iv.group(2))
            if hi > lo:
                found.append((p["ParameterName"], lo, hi, p.get("ParameterValue")))
    return sorted(found)


def _user_overrides(rds, group):
    return {p["ParameterName"]: p.get("ParameterValue")
            for p in _listing(rds, group, Source="user")}


def _converge(read, goal, *, budget_s=120.0):
    """Poll ``read()`` until it equals ``goal``; raise naming the last read."""
    end = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen == goal:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"wanted {goal!r}, last read {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A ModifyDBParameterGroup request whose third value is above its range is refused whole:
    the two valid values in it are not applied, and the same two alone are.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBParameterGroup.html
    """
    rds = ctx.client("rds")
    group = ctx.unique_name("sim2real-pgatomic-")
    resp = rds.create_db_parameter_group(
        DBParameterGroupName=group,
        DBParameterGroupFamily=_FAMILY,
        Description="sim2real all-or-nothing modify",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _cleanup_group(rds, g))
    arn = resp["DBParameterGroup"]["DBParameterGroupArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:rds:{ctx.region}:{ctx.account}:pg:{group}", arn), (
        f"group ARN has an unexpected shape: {arn!r}")

    picks = _ranged(_listing(rds, group))[:3]
    assert len(picks) == 3, f"{_FAMILY} offers only {len(picks)} dynamic integer parameters"
    valid = [
        {"ParameterName": n, "ApplyMethod": "immediate",
         "ParameterValue": str(lo) if cur != str(lo) else str(lo + 1)}
        for n, lo, _hi, cur in picks[:2]
    ]
    bad_name, _lo, bad_hi, _ = picks[2]
    above = str(bad_hi + 1)
    invalid = {"ParameterName": bad_name, "ApplyMethod": "immediate", "ParameterValue": above}

    code, message = _code_and_message(lambda: rds.modify_db_parameter_group(
        DBParameterGroupName=group, Parameters=valid + [invalid]))
    assert code == "InvalidParameterValue", (
        f"the out-of-range request was refused with code {code!r}")
    assert message.startswith(f"Value: {above} is outside of range: ") and message.endswith(
        f" for parameter: {bad_name}"), (
        f"the refusal should name the value, its range and the parameter, got {message!r}")

    assert _user_overrides(rds, group) == {}, (
        f"a refused request applied part of itself: {_user_overrides(rds, group)!r}")

    ok = rds.modify_db_parameter_group(DBParameterGroupName=group, Parameters=valid)
    assert ok["DBParameterGroupName"] == group, f"modify answered {ok!r}"
    _converge(lambda: _user_overrides(rds, group),
              {v["ParameterName"]: v["ParameterValue"] for v in valid})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
