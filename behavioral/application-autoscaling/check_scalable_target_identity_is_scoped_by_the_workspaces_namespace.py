"""scalable-target-identity-is-scoped-by-the-workspaces-namespace."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scalable-target-identity-is-scoped-by-the-workspaces-namespace"
GROUP = "scalable-targets"
SERVICES = ["application-autoscaling"]

_POOL_NS = "workspaces"
_POOL_DIM = "workspaces:workspacespool:DesiredUserSessions"
_TABLE_NS = "dynamodb"
_READ_DIM = "dynamodb:table:ReadCapacityUnits"


def _denial(call) -> tuple:
    """Return the (code, message) pair ``call`` is refused with; raise if it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted with {answer!r}, expected a refusal")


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


def _keys(aas, ns: str, resource_id: str) -> list:
    out = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(
            ServiceNamespace=ns, ResourceIds=[resource_id]):
        out.extend((t["ServiceNamespace"], t["ResourceId"], t["ScalableDimension"])
                   for t in page["ScalableTargets"])
    return out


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
    """A registered table target is found only under its own namespace: a workspaces-namespace
    listing of its resource ID is empty and a workspaces-namespace deregister of it answers
    ObjectNotFoundException, while the target stays registered under dynamodb.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DescribeScalableTargets.html
    """
    aas = ctx.client("application-autoscaling")
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-wsscope-")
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
    resource_id = f"table/{table}"
    ctx.on_cleanup(_gone_ok(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_TABLE_NS, ResourceId=resource_id, ScalableDimension=_READ_DIM),
        "ObjectNotFoundException"))
    aas.register_scalable_target(
        ServiceNamespace=_TABLE_NS, ResourceId=resource_id, ScalableDimension=_READ_DIM,
        MinCapacity=1, MaxCapacity=2)

    own = [(_TABLE_NS, resource_id, _READ_DIM)]
    seen = _settled(ctx, lambda: _keys(aas, _TABLE_NS, resource_id), own)
    assert seen == own, f"the table target lists under dynamodb as {seen!r}, expected {own!r}"

    other = _keys(aas, _POOL_NS, resource_id)
    assert other == [], f"the table's resource ID lists under the workspaces namespace: {other!r}"

    got = _denial(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_POOL_NS, ResourceId=resource_id, ScalableDimension=_POOL_DIM))
    wanted = (
        f"No scalable target found for service namespace: {_POOL_NS}, resource ID: "
        f"{resource_id}, scalable dimension: {_POOL_DIM}")
    assert got == ("ObjectNotFoundException", wanted), (
        f"deregistering the table's resource ID under workspaces gave {got!r}")

    kept = _keys(aas, _TABLE_NS, resource_id)
    assert kept == own, f"after the refused deregister the dynamodb listing is {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
