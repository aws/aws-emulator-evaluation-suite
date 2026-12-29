"""tag-resource-past-fifty-with-existing-tags-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-past-fifty-with-existing-tags-rejected"
GROUP = "tagging"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_DIM = "dynamodb:table:WriteCapacityUnits"
_LIMIT_MESSAGE = "The resultant tag set must not have more than 50 user tags."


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tags_until(aas, arn: str, expected: dict, budget_s: float) -> dict:
    """The target's tag map once it equals ``expected``; raises with the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        current = aas.list_tags_for_resource(ResourceARN=arn)["Tags"]
        if current == expected:
            return current
        if time.monotonic() > deadline:
            raise AssertionError(
                f"tag map never settled: expected {len(expected)} keys, last read had "
                f"{len(current)}; missing {sorted(set(expected) - set(current))!r}, "
                f"extra {sorted(set(current) - set(expected))!r}"
            )
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """The 50 user-tag limit counts the tags a target already holds: a request adding past it is
    refused whole, the same keys up to 50 are accepted, and re-valuing a held key adds nothing.
    """
    aas = ctx.client("application-autoscaling")
    ddb = ctx.client("dynamodb")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 120.0))

    table = ctx.unique_name("sim2real-aas-tagcap-")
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
    arn = aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        MinCapacity=1, MaxCapacity=2, Tags={"sim2real": CHECK},
    )["ScalableTargetARN"]
    ctx.on_cleanup(_teardown(
        lambda r=resource_id: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_DIM),
        "ObjectNotFoundException",
    ))

    # Positive control: 40 more keys bring the target to 41 user tags.
    held = {"sim2real": CHECK}
    first_batch = {f"held-{i:02d}": f"a{i}" for i in range(40)}
    aas.tag_resource(ResourceARN=arn, Tags=first_batch)
    held.update(first_batch)
    _tags_until(aas, arn, held, budget)

    # Ten new keys would make 51: the whole request is refused and nothing of it lands.
    over = {f"extra-{i:02d}": f"b{i}" for i in range(10)}
    got = _refusal(lambda: aas.tag_resource(ResourceARN=arn, Tags=over))
    assert got == ("ValidationException", _LIMIT_MESSAGE), (
        f"adding 10 keys to a target holding 41 user tags: expected "
        f"('ValidationException', {_LIMIT_MESSAGE!r}), got {got!r}"
    )
    after_refusal = aas.list_tags_for_resource(ResourceARN=arn)["Tags"]
    assert after_refusal == held, (
        f"the refused request changed the tag map: {len(after_refusal)} keys, "
        f"unexpected {sorted(set(after_refusal) - set(held))!r}"
    )

    # Legal neighbour: nine of the same keys make exactly 50 and are accepted.
    at_limit = {k: over[k] for k in sorted(over)[:9]}
    aas.tag_resource(ResourceARN=arn, Tags=at_limit)
    held.update(at_limit)
    _tags_until(aas, arn, held, budget)

    # At 50, new values for held keys replace values without adding to the count.
    revalued = {k: f"c{i}" for i, k in enumerate(sorted(first_batch)[:5])}
    aas.tag_resource(ResourceARN=arn, Tags=revalued)
    held.update(revalued)
    final = _tags_until(aas, arn, held, budget)
    assert len(final) == 50, f"expected 50 user tags after re-valuing held keys, got {len(final)}"

    # One genuinely new key at 50 is refused the same way.
    last_key = sorted(over)[9]
    got = _refusal(lambda: aas.tag_resource(ResourceARN=arn, Tags={last_key: "d"}))
    assert got == ("ValidationException", _LIMIT_MESSAGE), (
        f"adding one key to a target holding 50 user tags: expected "
        f"('ValidationException', {_LIMIT_MESSAGE!r}), got {got!r}"
    )
    still = aas.list_tags_for_resource(ResourceARN=arn)["Tags"]
    assert last_key not in still and still == held, (
        f"the refused 51st key changed the tag map: {len(still)} keys, has {last_key!r}: "
        f"{last_key in still}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
