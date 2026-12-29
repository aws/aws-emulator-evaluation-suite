"""concurrent-if-not-exists-counter-seeds-an-absent-item-once."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "concurrent-if-not-exists-counter-seeds-an-absent-item-once"
GROUP = "atomic_counters"
SERVICES = ["dynamodb"]

_WRITERS = 8
_SEED = 40
_STEP = 7


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Parallel `SET c = if_not_exists(c, :seed) + :step` updates on an item that does not exist
    yet apply one after another: the seed is used once and each writer sees a distinct total.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-seedctr-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "name", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "name", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    key = {"name": {"S": "page-views"}}
    absent = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert "Item" not in absent, f"the counter item exists before any update: {absent['Item']!r}"

    def bump(_: int) -> int:
        resp = ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #c = if_not_exists(#c, :seed) + :step",
            ExpressionAttributeNames={"#c": "views"},
            ExpressionAttributeValues={":seed": {"N": str(_SEED)}, ":step": {"N": str(_STEP)}},
            ReturnValues="UPDATED_NEW",
        )
        return int(resp["Attributes"]["views"]["N"])

    with ThreadPoolExecutor(max_workers=_WRITERS) as pool:
        seen = sorted(pool.map(bump, range(_WRITERS)))

    expected = [_SEED + _STEP * n for n in range(1, _WRITERS + 1)]
    assert seen == expected, (
        f"the {_WRITERS} updates returned totals {seen!r}; serialized updates give {expected!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert final is not None, "no counter item after the updates"
    assert final == {"name": {"S": "page-views"}, "views": {"N": str(expected[-1])}}, (
        f"the counter item reads {final!r}; expected views={expected[-1]}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
