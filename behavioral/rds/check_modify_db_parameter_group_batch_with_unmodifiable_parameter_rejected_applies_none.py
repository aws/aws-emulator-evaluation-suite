"""modify-db-parameter-group-batch-with-unmodifiable-parameter-rejected-applies-none."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-db-parameter-group-batch-with-unmodifiable-parameter-rejected-applies-none"
GROUP = "parameter-group"
SERVICES = ["rds"]

_FAMILY = "mysql8.0"
_DYNAMIC = "max_allowed_packet"
_FIXED = "basedir"
_FIRST, _SECOND = "16777216", "33554432"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the group's own not-found code means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, int, str]:
    """``(code, status, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _params(rds, group: str, *names: str) -> dict:
    """The named parameters of ``group`` as DescribeDBParameters lists them, keyed by name."""
    found = {}
    for page in rds.get_paginator("describe_db_parameters").paginate(DBParameterGroupName=group):
        for p in page["Parameters"]:
            if p["ParameterName"] in names:
                found[p["ParameterName"]] = p
    return found


def _settled(ctx, rds, group: str, value: str) -> dict:
    """Read the dynamic parameter until it shows ``value`` from a user source, bounded in time."""
    left = ctx.time_left()
    end = time.monotonic() + (60.0 if left is None else max(min(60.0, left - 10), 0))
    while True:
        got = _params(rds, group, _DYNAMIC)[_DYNAMIC]
        if (got.get("ParameterValue"), got["Source"]) == (value, "user"):
            return got
        if time.monotonic() >= end:
            raise AssertionError(f"{_DYNAMIC} never read back as {value!r} from 'user': {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ModifyDBParameterGroup batch that pairs a modifiable dynamic parameter with one that is not
    modifiable is refused with InvalidParameterValue and applies neither: the dynamic parameter
    keeps its earlier value, and the same batch without the unmodifiable entry then applies.
    """
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-pgbatch-").lower()
    made = rds.create_db_parameter_group(
        DBParameterGroupName=name, DBParameterGroupFamily=_FAMILY,
        Description="batch atomicity", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBParameterGroup"]
    ctx.on_cleanup(_teardown(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=name),
        "DBParameterGroupNotFound",
    ))
    assert re.match(
        rf"^arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:pg:{re.escape(name)}$",
        made["DBParameterGroupArn"],
    ), "create returned an ARN of unexpected shape"

    listed = _params(rds, name, _DYNAMIC, _FIXED)
    assert (listed[_DYNAMIC]["IsModifiable"], listed[_DYNAMIC]["ApplyType"]) == (True, "dynamic"), (
        f"{_DYNAMIC} listed as {listed[_DYNAMIC]!r}, expected a modifiable dynamic parameter"
    )
    assert listed[_FIXED]["IsModifiable"] is False, (
        f"{_FIXED} listed as {listed[_FIXED]!r}, expected it not modifiable"
    )

    def dynamic(value: str) -> dict:
        return {"ParameterName": _DYNAMIC, "ParameterValue": value, "ApplyMethod": "immediate"}

    fixed = {"ParameterName": _FIXED, "ParameterValue": "/rdsdbbin/other",
             "ApplyMethod": "pending-reboot"}

    rds.modify_db_parameter_group(DBParameterGroupName=name, Parameters=[dynamic(_FIRST)])
    _settled(ctx, rds, name, _FIRST)

    got = _refusal(lambda: rds.modify_db_parameter_group(
        DBParameterGroupName=name, Parameters=[dynamic(_SECOND), fixed],
    ))
    assert got == ("InvalidParameterValue", 400, f"The parameter {_FIXED} cannot be modified."), (
        f"the batch with {_FIXED} was answered {got!r}"
    )

    after = _params(rds, name, _DYNAMIC, _FIXED)
    assert (after[_DYNAMIC].get("ParameterValue"), after[_DYNAMIC]["Source"]) == (_FIRST, "user"), (
        f"{_DYNAMIC} read back as {after[_DYNAMIC]!r} after the refused batch, expected {_FIRST!r}"
    )
    assert after[_FIXED].get("ParameterValue") == listed[_FIXED].get("ParameterValue"), (
        f"{_FIXED} read back as {after[_FIXED]!r} after the refused batch"
    )

    rds.modify_db_parameter_group(DBParameterGroupName=name, Parameters=[dynamic(_SECOND)])
    _settled(ctx, rds, name, _SECOND)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
