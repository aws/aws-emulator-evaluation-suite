"""local-secondary-index-as-a-scalable-target-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_NS = "dynamodb"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap, left - 90.0))


def _settle(ctx, read, done, *, cap: float, what: str):
    """Re-read until ``done(value)`` holds; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + _budget(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2.0)


def _table_ready(ddb, name):
    t = ddb.describe_table(TableName=name)["Table"]
    if t["TableStatus"] != "ACTIVE":
        return None
    if any(g["IndexStatus"] != "ACTIVE" for g in t.get("GlobalSecondaryIndexes", [])):
        return None
    return t


def _drop_table(ddb, name):
    """Delete the table once no update holds it, then wait until DynamoDB reports it gone."""
    pause = 2.0
    for _ in range(10):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException":
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    else:
        raise AssertionError(f"table {name!r} stayed in use through every delete attempt")
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _targets(aas, resource_id):
    out = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(
            ServiceNamespace=_NS, ResourceIds=[resource_id]):
        out.extend(page["ScalableTargets"])
    return out


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


CHECK = "local-secondary-index-as-a-scalable-target-rejected"
GROUP = "index-scaling"
SERVICES = ["application-autoscaling", "dynamodb"]

_INDEX_WCU = "dynamodb:index:WriteCapacityUnits"
_LOCAL = "by-rank"
_GLOBAL = "by-team"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterScalableTarget refuses an index write dimension naming a table's local secondary
    index, which has no capacity of its own, while the same table's GSI registers.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/LSI.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    table = ctx.unique_name("sim2real-xsvc-lsiscale-")
    local_id = f"table/{table}/index/{_LOCAL}"
    global_id = f"table/{table}/index/{_GLOBAL}"
    capacity = {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1}

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"}
                              for n in ("pk", "sk", "rank", "team")],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                   {"AttributeName": "sk", "KeyType": "RANGE"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput=capacity,
        LocalSecondaryIndexes=[{
            "IndexName": _LOCAL,
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"},
                          {"AttributeName": "rank", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        GlobalSecondaryIndexes=[{
            "IndexName": _GLOBAL,
            "KeySchema": [{"AttributeName": "team", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "ProvisionedThroughput": capacity,
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    described = _settle(ctx, lambda: _table_ready(ddb, table), bool, cap=300,
                        what=f"table {table} and its indexes ACTIVE")
    local_names = [i["IndexName"] for i in described["LocalSecondaryIndexes"]]
    assert local_names == [_LOCAL], f"the table lists local indexes {local_names!r}"

    # A refused registration stores nothing; this covers a target that wrongly accepts it.
    ctx.on_cleanup(_teardown(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=local_id, ScalableDimension=_INDEX_WCU),
        "ObjectNotFoundException"))
    got = _refusal(lambda: aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=local_id, ScalableDimension=_INDEX_WCU,
        MinCapacity=1, MaxCapacity=2))
    assert got == ("ValidationException", f"DynamoDB index does not exist: {local_id}"), (
        f"registering the local index {_LOCAL} was refused with {got!r}")
    listed = _targets(aas, local_id)
    assert listed == [], f"the refused local index registration was stored: {listed!r}"

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=global_id,
                                 ScalableDimension=_INDEX_WCU, MinCapacity=1, MaxCapacity=2)
    ctx.on_cleanup(_teardown(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=global_id, ScalableDimension=_INDEX_WCU),
        "ObjectNotFoundException"))
    listed = _settle(ctx, lambda: _targets(aas, global_id), bool, cap=60,
                     what=f"a scalable target for {_GLOBAL}")
    got = [(t["ResourceId"], t["ScalableDimension"], t["MinCapacity"], t["MaxCapacity"])
           for t in listed]
    assert got == [(global_id, _INDEX_WCU, 1, 2)], f"the global index targets are {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
