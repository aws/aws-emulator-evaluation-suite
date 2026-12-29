"""workspaces-pool-target-needs-both-capacity-bounds-only-when-new."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workspaces-pool-target-needs-both-capacity-bounds-only-when-new"
GROUP = "scalable-targets"
SERVICES = ["application-autoscaling"]

_POOL_NS = "workspaces"
_POOL_DIM = "workspaces:workspacespool:DesiredUserSessions"
_TABLE_NS = "dynamodb"
_TABLE_DIM = "dynamodb:table:WriteCapacityUnits"


def _denial(call) -> tuple:
    """Return the (code, message) pair ``call`` is refused with; raise if it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the registration was accepted with {answer!r}, expected a refusal")


def _gone_ok(undo, *codes: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already done."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _drop_table(ddb, name: str) -> None:
    for attempt in range(6):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 40})


def _bounds(aas, ns: str, resource_id: str, dim: str) -> list:
    found = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(
            ServiceNamespace=ns, ResourceIds=[resource_id], ScalableDimension=dim):
        found.extend((t["MinCapacity"], t["MaxCapacity"]) for t in page["ScalableTargets"])
    return found


def _suspended(aas, table_target: str) -> list:
    found = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(
            ServiceNamespace=_TABLE_NS, ResourceIds=[table_target], ScalableDimension=_TABLE_DIM):
        found.extend((t["MinCapacity"], t["MaxCapacity"],
                      t["SuspendedState"]["ScheduledScalingSuspended"])
                     for t in page["ScalableTargets"])
    return found


def _settled(ctx, read, want):
    """Re-read until ``read()`` equals ``want`` inside a bounded window; return the last read."""
    stop = time.monotonic() + 60.0
    left = ctx.time_left()
    if left is not None:
        stop = min(stop, time.monotonic() + max(5.0, left - 90.0))
    seen = read()
    while seen != want and time.monotonic() < stop:
        time.sleep(2)
        seen = read()
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A first registration of a workspacespool/<pool ID> target is refused until it names both
    MinCapacity and MaxCapacity, the minimum asked for first and nothing listed after; a target
    that already exists takes a re-registration naming neither and keeps its bounds.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_RegisterScalableTarget.html
    """
    aas = ctx.client("application-autoscaling")
    ddb = ctx.client("dynamodb")

    seed = hashlib.sha256(ctx.unique_name("sim2real-wsbounds-").encode()).hexdigest()
    pool_target = f"workspacespool/wspool-{seed[:9]}"
    asked = (
        ("neither bound", {}, "Minimum capacity must be specified"),
        ("only MinCapacity", {"MinCapacity": 1}, "Maximum capacity must be specified"),
        ("only MaxCapacity", {"MaxCapacity": 3}, "Minimum capacity must be specified"),
    )
    ctx.on_cleanup(_gone_ok(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_POOL_NS, ResourceId=pool_target, ScalableDimension=_POOL_DIM),
        "ObjectNotFoundException"))
    for label, extra, wanted in asked:
        got = _denial(lambda e=extra: aas.register_scalable_target(
            ServiceNamespace=_POOL_NS, ResourceId=pool_target, ScalableDimension=_POOL_DIM, **e))
        assert got == ("ValidationException", wanted), (
            f"a new pool target with {label} was refused as {got!r}, "
            f"expected ('ValidationException', {wanted!r})")
    listed = _bounds(aas, _POOL_NS, pool_target, _POOL_DIM)
    assert listed == [], f"the refused pool registrations left targets listed: {listed!r}"

    # Legal neighbour: once a target exists, a re-registration may omit both bounds.
    table = ctx.unique_name("sim2real-wsbounds-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 40})
    table_target = f"table/{table}"
    ctx.on_cleanup(_gone_ok(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_TABLE_NS, ResourceId=table_target, ScalableDimension=_TABLE_DIM),
        "ObjectNotFoundException"))

    got = _denial(lambda: aas.register_scalable_target(
        ServiceNamespace=_TABLE_NS, ResourceId=table_target, ScalableDimension=_TABLE_DIM))
    assert got == ("ValidationException", "Minimum capacity must be specified"), (
        f"a new table target with neither bound was refused as {got!r}")

    aas.register_scalable_target(
        ServiceNamespace=_TABLE_NS, ResourceId=table_target, ScalableDimension=_TABLE_DIM,
        MinCapacity=1, MaxCapacity=3)
    seen = _settled(ctx, lambda: _bounds(aas, _TABLE_NS, table_target, _TABLE_DIM), [(1, 3)])
    assert seen == [(1, 3)], f"the registered table target lists bounds {seen!r}, expected [(1, 3)]"

    aas.register_scalable_target(
        ServiceNamespace=_TABLE_NS, ResourceId=table_target, ScalableDimension=_TABLE_DIM,
        SuspendedState={"ScheduledScalingSuspended": True})
    after = _settled(ctx, lambda: _suspended(aas, table_target), [(1, 3, True)])
    assert after == [(1, 3, True)], (
        f"re-registering the existing target without bounds left {after!r}, "
        "expected [(1, 3, True)]")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
