"""register-response-arn-is-the-target-identity-per-dimension."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-response-arn-is-the-target-identity-per-dimension"
GROUP = "identity"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_READ = "dynamodb:table:ReadCapacityUnits"
_WRITE = "dynamodb:table:WriteCapacityUnits"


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


def _described(aas, resource_id: str, dimension: str, want_max: int, budget_s: float) -> dict:
    """The one described target for ``dimension`` once it shows MaxCapacity ``want_max``."""
    deadline = time.monotonic() + budget_s
    while True:
        found = aas.describe_scalable_targets(
            ServiceNamespace=_NS, ResourceIds=[resource_id], ScalableDimension=dimension
        )["ScalableTargets"]
        if len(found) == 1 and found[0]["MaxCapacity"] == want_max:
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{dimension}: expected one target with MaxCapacity {want_max}, last read "
                f"{[(t['ScalableDimension'], t['MaxCapacity']) for t in found]!r}"
            )
        time.sleep(1.0)


def _tags_until(aas, arn: str, expected: dict, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        current = aas.list_tags_for_resource(ResourceARN=arn)["Tags"]
        if current == expected:
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"expected tags {expected!r}, last read {current!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RegisterScalableTarget answers with the target's ARN: the one DescribeScalableTargets and
    the tagging API name, kept across an update, and distinct for each dimension of one resource.
    """
    aas = ctx.client("application-autoscaling")
    ddb = ctx.client("dynamodb")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 120.0))

    table = ctx.unique_name("sim2real-aas-arnid-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=table: ddb.delete_table(TableName=n), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    resource_id = f"table/{table}"

    write_arn = aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_WRITE,
        MinCapacity=1, MaxCapacity=2, Tags={"sim2real": CHECK, "dimension": "write"},
    )["ScalableTargetARN"]
    ctx.on_cleanup(_teardown(
        lambda r=resource_id: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_WRITE),
        "ObjectNotFoundException",
    ))
    shape = (rf"arn:aws[a-z-]*:application-autoscaling:{re.escape(ctx.region)}:"
             rf"{re.escape(ctx.account)}:scalable-target/[a-zA-Z0-9-]+")
    assert re.fullmatch(shape, write_arn), (
        f"register response ScalableTargetARN does not have the scalable-target ARN form "
        f"for this account and region: {write_arn!r}"
    )

    described = _described(aas, resource_id, _WRITE, 2, budget)
    assert described["ScalableTargetARN"] == write_arn, (
        "DescribeScalableTargets names the write target by a different ARN than the register "
        f"response: {described['ScalableTargetARN']!r} vs {write_arn!r}"
    )
    write_tags = _tags_until(aas, write_arn, {"sim2real": CHECK, "dimension": "write"}, budget)
    assert write_tags["dimension"] == "write", f"tags read through the ARN: {write_tags!r}"

    # Updating the same target answers with the same ARN.
    updated_arn = aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_WRITE, MaxCapacity=3,
    )["ScalableTargetARN"]
    assert updated_arn == write_arn, (
        f"updating the registered target answered a different ARN: {updated_arn!r} vs {write_arn!r}"
    )
    assert _described(aas, resource_id, _WRITE, 3, budget)["ScalableTargetARN"] == write_arn, (
        "the updated target is no longer described under the ARN it was registered with"
    )

    # The other dimension of the same table is a separate target with its own ARN and tags.
    read_arn = aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_READ,
        MinCapacity=1, MaxCapacity=2, Tags={"sim2real": CHECK, "dimension": "read"},
    )["ScalableTargetARN"]
    ctx.on_cleanup(_teardown(
        lambda r=resource_id: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_READ),
        "ObjectNotFoundException",
    ))
    assert re.fullmatch(shape, read_arn), f"read target ARN has an unexpected form: {read_arn!r}"
    assert read_arn != write_arn, "two dimensions of one table were answered with the same ARN"
    assert _described(aas, resource_id, _READ, 2, budget)["ScalableTargetARN"] == read_arn, (
        "DescribeScalableTargets names the read target by a different ARN than its register response"
    )
    _tags_until(aas, read_arn, {"sim2real": CHECK, "dimension": "read"}, budget)

    # Tagging through one ARN leaves the other target's tags as they were.
    aas.tag_resource(ResourceARN=read_arn, Tags={"only-on": "read"})
    _tags_until(aas, read_arn, {"sim2real": CHECK, "dimension": "read", "only-on": "read"}, budget)
    write_after = aas.list_tags_for_resource(ResourceARN=write_arn)["Tags"]
    assert write_after == {"sim2real": CHECK, "dimension": "write"}, (
        f"tagging the read target's ARN changed the write target's tags: {write_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
