"""copy-db-cluster-parameter-group-onto-existing-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-db-cluster-parameter-group-onto-existing-name-rejected"
GROUP = "parameter-groups"
SERVICES = ["neptune"]

_FAMILY = "neptune1.4"
_THRESHOLD = "neptune_slow_query_log_threshold"
_EXPIRY = "neptune_streams_expiry_days"
_COPY_DESCRIPTION = "sim2real copied cluster parameters"
_HOLDER_DESCRIPTION = "sim2real cluster parameters that hold the name"


def _error(fn) -> tuple:
    """(Code, Message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _user(nep, name: str) -> dict:
    """User-set ParameterName -> ParameterValue across every page of DescribeDBClusterParameters."""
    out = {}
    for page in nep.get_paginator("describe_db_cluster_parameters").paginate(
            DBClusterParameterGroupName=name, Source="user"):
        for p in page["Parameters"]:
            out[p["ParameterName"]] = p.get("ParameterValue")
    return out


def _describe(nep, name: str) -> tuple:
    g = nep.describe_db_cluster_parameter_groups(
        DBClusterParameterGroupName=name)["DBClusterParameterGroups"][0]
    return g["DBParameterGroupFamily"], g["Description"]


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
        nep.delete_db_cluster_parameter_group(DBClusterParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CopyDBClusterParameterGroup carries the source's user values to a new name, and copying onto
    a name another group holds fails with DBParameterGroupAlreadyExists and leaves that group as it was.
    """
    nep = ctx.client("neptune")
    source = ctx.unique_name("sim2real-nep-cpsrc-").lower()
    fresh = ctx.unique_name("sim2real-nep-cpnew-").lower()
    holder = ctx.unique_name("sim2real-nep-cphold-").lower()
    tag = [{"Key": "sim2real", "Value": source}]

    nep.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=source, DBParameterGroupFamily=_FAMILY,
        Description="sim2real copy source", Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop(nep, source))
    nep.modify_db_cluster_parameter_group(DBClusterParameterGroupName=source, Parameters=[
        {"ParameterName": _THRESHOLD, "ParameterValue": "7000", "ApplyMethod": "immediate"},
        {"ParameterName": _EXPIRY, "ParameterValue": "3", "ApplyMethod": "pending-reboot"},
    ])
    want = {_THRESHOLD: "7000", _EXPIRY: "3"}
    got = _settle(lambda: _user(nep, source), lambda r: r == want)
    assert got == want, f"source user parameters read {got!r}, expected {want!r}"

    nep.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=holder, DBParameterGroupFamily=_FAMILY,
        Description=_HOLDER_DESCRIPTION, Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop(nep, holder))

    # Positive control: the same copy to a name nobody holds.
    copied = nep.copy_db_cluster_parameter_group(
        SourceDBClusterParameterGroupIdentifier=source,
        TargetDBClusterParameterGroupIdentifier=fresh,
        TargetDBClusterParameterGroupDescription=_COPY_DESCRIPTION, Tags=tag,
    )["DBClusterParameterGroup"]
    ctx.on_cleanup(lambda: _drop(nep, fresh))
    assert copied["DBClusterParameterGroupName"] == fresh, f"copy answered {copied!r}"
    assert _describe(nep, fresh) == (_FAMILY, _COPY_DESCRIPTION), (
        f"the copy reads {_describe(nep, fresh)!r}"
    )
    got = _settle(lambda: _user(nep, fresh), lambda r: r == want)
    assert got == want, f"the copy's user parameters read {got!r}, expected {want!r}"

    refused = _error(lambda: nep.copy_db_cluster_parameter_group(
        SourceDBClusterParameterGroupIdentifier=source,
        TargetDBClusterParameterGroupIdentifier=holder,
        TargetDBClusterParameterGroupDescription=_COPY_DESCRIPTION, Tags=tag,
    ))
    assert refused == ("DBParameterGroupAlreadyExists", f"Parameter group {holder} already exists"), (
        f"copying onto a held name answered {refused!r}"
    )
    assert _describe(nep, holder) == (_FAMILY, _HOLDER_DESCRIPTION), (
        f"the holder reads {_describe(nep, holder)!r} after the refused copy"
    )
    assert _user(nep, holder) == {}, f"the holder gained user values {_user(nep, holder)!r}"

    # Free the name; the identical copy then lands.
    nep.delete_db_cluster_parameter_group(DBClusterParameterGroupName=holder)
    missing = _error(lambda: nep.describe_db_cluster_parameter_groups(
        DBClusterParameterGroupName=holder))
    assert missing == ("DBParameterGroupNotFound", f"DBClusterParameterGroup not found: {holder}"), (
        f"the deleted holder answered {missing!r}"
    )
    again = nep.copy_db_cluster_parameter_group(
        SourceDBClusterParameterGroupIdentifier=source,
        TargetDBClusterParameterGroupIdentifier=holder,
        TargetDBClusterParameterGroupDescription=_COPY_DESCRIPTION, Tags=tag,
    )["DBClusterParameterGroup"]
    assert again["DBClusterParameterGroupName"] == holder, f"retried copy answered {again!r}"
    assert _describe(nep, holder) == (_FAMILY, _COPY_DESCRIPTION), (
        f"the retried copy reads {_describe(nep, holder)!r}"
    )
    got = _settle(lambda: _user(nep, holder), lambda r: r == want)
    assert got == want, f"the retried copy's user parameters read {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
