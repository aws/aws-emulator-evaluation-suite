"""modify-db-parameter-group-twenty-one-parameters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-db-parameter-group-twenty-one-parameters-rejected"
GROUP = "parameter-groups"
SERVICES = ["rds"]

_FAMILY = "mysql8.0"
_RANGE = re.compile(r"^(\d+)-(\d+)$")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_group(rds, name):
    try:
        rds.delete_db_parameter_group(DBParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


def _all_parameters(rds, name, **extra):
    pages = rds.get_paginator("describe_db_parameters").paginate(
        DBParameterGroupName=name, **extra
    )
    return [p for page in pages for p in page["Parameters"]]


def _editable_integers(params):
    """Dynamic, modifiable integer parameters with a numeric range, sorted by name."""
    picked = []
    for p in params:
        bounds = _RANGE.match(p.get("AllowedValues", ""))
        if (p.get("IsModifiable") and p.get("ApplyType") == "dynamic"
                and p.get("DataType") == "integer" and bounds):
            lo, hi = int(bounds.group(1)), int(bounds.group(2))
            if hi > lo:
                picked.append((p["ParameterName"], lo, hi, p.get("ParameterValue")))
    return sorted(picked)


def _change(entry):
    name, lo, _hi, current = entry
    value = str(lo) if current != str(lo) else str(lo + 1)
    return {"ParameterName": name, "ParameterValue": value, "ApplyMethod": "immediate"}


def _user_values(rds, group):
    return {p["ParameterName"]: p.get("ParameterValue")
            for p in _all_parameters(rds, group, Source="user")}


def _settle(read, want, *, budget_s=120.0):
    """Poll ``read()`` until it equals ``want``; raise quoting the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"read never reached {want!r}; last read {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ModifyDBParameterGroup takes at most 20 parameters per request: 21 are refused with none
    applied, while the same first 20 in one request are all applied and read back as user values.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBParameterGroup.html
    """
    rds = ctx.client("rds")
    group = ctx.unique_name("sim2real-pg21-")
    created = rds.create_db_parameter_group(
        DBParameterGroupName=group,
        DBParameterGroupFamily=_FAMILY,
        Description="sim2real parameter count bound",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _drop_group(rds, g))
    made = created["DBParameterGroup"]
    assert made["DBParameterGroupName"] == group, f"created group is named {made!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:rds:{ctx.region}:{ctx.account}:pg:{group}",
                        made["DBParameterGroupArn"]), (
        f"group ARN has an unexpected shape: {made['DBParameterGroupArn']!r}")

    candidates = _editable_integers(_all_parameters(rds, group))
    assert len(candidates) >= 21, (
        f"{_FAMILY} offers only {len(candidates)} dynamic integer parameters with a range")
    changes = [_change(c) for c in candidates[:21]]

    code, message = _refusal(lambda: rds.modify_db_parameter_group(
        DBParameterGroupName=group, Parameters=changes))
    assert (code, message) == (
        "InvalidParameterCombination",
        "Cannot modify more than 20 parameters in a single request",
    ), f"21 parameters were refused with {code!r}: {message!r}"

    assert _user_values(rds, group) == {}, (
        f"the refused request left user values behind: {_user_values(rds, group)!r}")

    accepted = rds.modify_db_parameter_group(DBParameterGroupName=group, Parameters=changes[:20])
    assert accepted["DBParameterGroupName"] == group, f"modify answered {accepted!r}"

    want = {c["ParameterName"]: c["ParameterValue"] for c in changes[:20]}
    _settle(lambda: _user_values(rds, group), want)

    left_out = changes[20]["ParameterName"]
    seen = {p["ParameterName"]: p for p in _all_parameters(rds, group)}
    assert seen[left_out].get("Source") != "user", (
        f"{left_out!r}, sent only in the refused request, reads as {seen[left_out]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
