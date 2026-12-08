"""update-item-capped-counter-admits-exactly-the-cap-of-ten-concurrent-increments."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-capped-counter-admits-exactly-the-cap-of-ten-concurrent-increments"
GROUP = "atomic-update"
SERVICES = ["dynamodb"]

_CALLERS = 10
_CAP = 6


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone; only not-found means already deleted."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Ten parallel UpdateItem increments guarded by seats < 6 each evaluate the item's latest
    state: exactly six succeed with the distinct values 1..6, every other one is refused seeing 6.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/WorkingWithItems.html#WorkingWithItems.ConditionalUpdate
    """
    ddb = ctx.client("dynamodb", config=Config(max_pool_connections=_CALLERS + 2))
    table = ctx.unique_name("sim2real-capctr-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    key = {"pk": {"S": "event-42"}}
    ddb.put_item(TableName=table, Item={**key, "seats": {"N": "0"}})

    def claim(_):
        try:
            got = ddb.update_item(
                TableName=table, Key=key,
                UpdateExpression="SET seats = seats + :one",
                ConditionExpression="seats < :cap",
                ExpressionAttributeValues={":one": {"N": "1"}, ":cap": {"N": str(_CAP)}},
                ReturnValues="UPDATED_NEW",
                ReturnValuesOnConditionCheckFailure="ALL_OLD",
            )
            return ("won", int(got["Attributes"]["seats"]["N"]))
        except ClientError as exc:
            err = exc.response["Error"]
            seen = exc.response.get("Item", {}).get("seats", {}).get("N")
            return ("lost", err["Code"], err.get("Message"), seen)

    with ThreadPoolExecutor(max_workers=_CALLERS) as pool:
        results = list(pool.map(claim, range(_CALLERS)))

    won = sorted(r[1] for r in results if r[0] == "won")
    lost = [r[1:] for r in results if r[0] == "lost"]
    assert won == list(range(1, _CAP + 1)), (
        f"successful increments returned {won!r}; each must see the latest value, giving 1..{_CAP} once each"
    )
    assert lost == [("ConditionalCheckFailedException", "The conditional request failed", str(_CAP))] * (
        _CALLERS - _CAP
    ), f"refused increments were {lost!r}; each must be refused against the item already at {_CAP}"

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "seats": {"N": str(_CAP)}}, f"the counter finished as {final!r}, expected {_CAP}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
