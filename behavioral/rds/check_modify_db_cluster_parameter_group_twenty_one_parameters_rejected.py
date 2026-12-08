"""modify-db-cluster-parameter-group-twenty-one-parameters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-db-cluster-parameter-group-twenty-one-parameters-rejected"
GROUP = "parameter-groups"
SERVICES = ["rds"]

_FAMILY = "aurora-mysql8.0"
_SPAN = re.compile(r"^(\d+)-(\d+)$")


def _rejection(call):
    """(code, message) ``call`` is refused with; acceptance raises."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {reply!r}")


def _delete_cluster_group(rds, name):
    try:
        rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


def _cluster_parameters(rds, name, **filters):
    pager = rds.get_paginator("describe_db_cluster_parameters")
    return [p for page in pager.paginate(DBClusterParameterGroupName=name, **filters)
            for p in page["Parameters"]]


def _tunable(params):
    """Sorted (name, low bound, current value) of dynamic integer parameters with a range."""
    out = []
    for p in params:
        span = _SPAN.match(p.get("AllowedValues", ""))
        if span and p.get("IsModifiable") and p.get("ApplyType") == "dynamic" \
                and p.get("DataType") == "integer" and int(span.group(2)) > int(span.group(1)):
            out.append((p["ParameterName"], int(span.group(1)), p.get("ParameterValue")))
    return sorted(out)


def _overrides(rds, name):
    return {p["ParameterName"]: p.get("ParameterValue")
            for p in _cluster_parameters(rds, name, Source="user")}


def _wait_for(read, target, *, budget_s=120.0):
    """Poll ``read()`` until it returns ``target``; raise naming the last answer."""
    limit = time.monotonic() + budget_s
    while True:
        now = read()
        if now == target:
            return now
        if time.monotonic() > limit:
            raise AssertionError(f"never read {target!r}; last answer {now!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ModifyDBClusterParameterGroup takes at most 20 parameters per request: 21 are refused and
    none applied, while the first 20 in one request are applied and read back as user values.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBClusterParameterGroup.html
    """
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-cpg21-")
    made = rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=name,
        DBParameterGroupFamily=_FAMILY,
        Description="sim2real cluster parameter count bound",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _delete_cluster_group(rds, n))
    arn = made["DBClusterParameterGroup"]["DBClusterParameterGroupArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:rds:{ctx.region}:{ctx.account}:cluster-pg:{name}",
                        arn), f"cluster group ARN has an unexpected shape: {arn!r}"

    tunable = _tunable(_cluster_parameters(rds, name))
    assert len(tunable) >= 21, (
        f"{_FAMILY} offers only {len(tunable)} dynamic integer parameters with a range")
    edits = [
        {"ParameterName": n, "ApplyMethod": "immediate",
         "ParameterValue": str(lo) if cur != str(lo) else str(lo + 1)}
        for n, lo, cur in tunable[:21]
    ]

    refusal = _rejection(lambda: rds.modify_db_cluster_parameter_group(
        DBClusterParameterGroupName=name, Parameters=edits))
    assert refusal == ("InvalidParameterCombination",
                       "Cannot modify more than 20 parameters in a single request"), (
        f"21 cluster parameters were refused with {refusal!r}")

    assert _overrides(rds, name) == {}, (
        f"the refused request left overrides behind: {_overrides(rds, name)!r}")

    ok = rds.modify_db_cluster_parameter_group(DBClusterParameterGroupName=name,
                                               Parameters=edits[:20])
    assert ok["DBClusterParameterGroupName"] == name, f"modify answered {ok!r}"
    _wait_for(lambda: _overrides(rds, name),
              {e["ParameterName"]: e["ParameterValue"] for e in edits[:20]})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
