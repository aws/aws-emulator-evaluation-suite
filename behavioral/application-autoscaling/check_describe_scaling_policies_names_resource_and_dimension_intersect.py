"""describe-scaling-policies-names-resource-and-dimension-intersect."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-scaling-policies-names-resource-and-dimension-intersect"
GROUP = "listing"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_READ = "dynamodb:table:ReadCapacityUnits"
_WRITE = "dynamodb:table:WriteCapacityUnits"
_METRIC = {_READ: "DynamoDBReadCapacityUtilization", _WRITE: "DynamoDBWriteCapacityUtilization"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_table(ctx, ddb, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: ddb.delete_table(TableName=n), "ResourceNotFoundException"))
    return name


def _query(aas, **filters) -> set:
    """Every (policy, resource, dimension) the filtered listing returns, across all its pages."""
    seen, token = set(), None
    while True:
        page = aas.describe_scaling_policies(
            ServiceNamespace=_NS, **filters, **({"NextToken": token} if token else {})
        )
        seen |= {(p["PolicyName"], p["ResourceId"], p["ScalableDimension"])
                 for p in page["ScalingPolicies"]}
        token = page.get("NextToken")
        if not token:
            return seen


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeScalingPolicies applies PolicyNames, ResourceId and ScalableDimension together: a
    name shared by several targets is narrowed to the resource and dimension given, never widened.
    """
    aas = ctx.client("application-autoscaling")
    ddb = ctx.client("dynamodb")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 150.0))

    table_a = _make_table(ctx, ddb, "sim2real-aas-polfa-")
    table_b = _make_table(ctx, ddb, "sim2real-aas-polfb-")
    for name in (table_a, table_b):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    rid_a, rid_b = f"table/{table_a}", f"table/{table_b}"

    for rid, dim in ((rid_a, _READ), (rid_a, _WRITE), (rid_b, _READ), (rid_b, _WRITE)):
        aas.register_scalable_target(
            ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=dim,
            MinCapacity=1, MaxCapacity=2, Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(
            lambda r=rid, d=dim: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=r, ScalableDimension=d),
            "ObjectNotFoundException",
        ))

    shared = ctx.unique_name("sim2real-shared-")
    lone = ctx.unique_name("sim2real-lone-")
    never = ctx.unique_name("sim2real-never-")
    placed = [(shared, rid_a, _READ), (shared, rid_a, _WRITE), (shared, rid_b, _READ),
              (lone, rid_b, _WRITE)]
    for policy, rid, dim in placed:
        aas.put_scaling_policy(
            PolicyName=policy, ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=dim,
            PolicyType="TargetTrackingScaling",
            TargetTrackingScalingPolicyConfiguration={
                "TargetValue": 70.0,
                "PredefinedMetricSpecification": {"PredefinedMetricType": _METRIC[dim]},
            },
        )
        ctx.on_cleanup(_teardown(
            lambda p=policy, r=rid, d=dim: aas.delete_scaling_policy(
                PolicyName=p, ServiceNamespace=_NS, ResourceId=r, ScalableDimension=d),
            "ObjectNotFoundException",
        ))

    # The name alone spans every target holding it; wait until all four placements list.
    deadline = time.monotonic() + budget
    while True:
        by_names = _query(aas, PolicyNames=[shared, lone])
        if by_names == set(placed):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"PolicyNames alone: expected {sorted(placed)!r}, last read {sorted(by_names)!r}"
            )
        time.sleep(1.0)

    shared_a = _query(aas, PolicyNames=[shared], ResourceId=rid_a)
    assert shared_a == {(shared, rid_a, _READ), (shared, rid_a, _WRITE)}, (
        f"PolicyNames + ResourceId should keep the shared name on table A's two dimensions: "
        f"{sorted(shared_a)!r}"
    )
    shared_b_read = _query(aas, PolicyNames=[shared, lone], ResourceId=rid_b, ScalableDimension=_READ)
    assert shared_b_read == {(shared, rid_b, _READ)}, (
        f"all three filters should leave one policy: {sorted(shared_b_read)!r}"
    )
    lone_on_a = _query(aas, PolicyNames=[lone], ResourceId=rid_a)
    assert lone_on_a == set(), (
        f"a name held only by table B was returned for table A: {sorted(lone_on_a)!r}"
    )
    lone_b_read = _query(aas, PolicyNames=[lone], ResourceId=rid_b, ScalableDimension=_READ)
    assert lone_b_read == set(), (
        f"a name held only on the write dimension was returned for read: {sorted(lone_b_read)!r}"
    )
    with_unknown = _query(aas, PolicyNames=[shared, never], ResourceId=rid_b)
    assert with_unknown == {(shared, rid_b, _READ)}, (
        f"an unknown name in PolicyNames should match nothing and drop nothing: "
        f"{sorted(with_unknown)!r}"
    )
    b_all = _query(aas, ResourceId=rid_b)
    assert b_all == {(shared, rid_b, _READ), (lone, rid_b, _WRITE)}, (
        f"ResourceId alone should list both of table B's policies: {sorted(b_all)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
