"""legacy-attribute-updates-dotted-name-writes-top-level-attribute-beside-boolean."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-attribute-updates-dotted-name-writes-top-level-attribute-beside-boolean"
GROUP = "legacy-attribute-updates-names"
SERVICES = ["dynamodb"]


def _poll_attempts(ctx) -> int:
    """Waiter attempts at 2 s each that fit the check's remaining time, at least 15."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return max(15, int((left - 40.0) / 2))


def _drop_table(ctx, ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _poll_attempts(ctx)}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A legacy AttributeUpdates key containing a dot names one top-level attribute, so PUT on
    "armed.since" succeeds beside a stored Boolean "armed", which a dotted projection path misses.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/LegacyConditionalParameters.AttributeUpdates.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-audot-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ctx, ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _poll_attempts(ctx)}
    )

    key = {"pk": {"S": "alarm-3"}}
    ddb.put_item(TableName=table, Item={**key, "armed": {"BOOL": True}})

    written = ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={"armed.since": {"Action": "PUT", "Value": {"N": "1700"}}},
        ReturnValues="ALL_NEW",
    )
    expected = {**key, "armed": {"BOOL": True}, "armed.since": {"N": "1700"}}
    assert written.get("Attributes") == expected, (
        f"PUT on the dotted name returned {written.get('Attributes')!r}, expected {expected!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored == expected, f"a consistent read returned {stored!r}, expected {expected!r}"

    by_name = ddb.get_item(
        TableName=table, Key=key, ConsistentRead=True,
        ProjectionExpression="#d", ExpressionAttributeNames={"#d": "armed.since"},
    )
    assert by_name.get("Item") == {"armed.since": {"N": "1700"}}, (
        f"projecting the dotted name through a placeholder returned {by_name.get('Item')!r}, "
        f"expected only armed.since = 1700"
    )

    by_path = ddb.get_item(
        TableName=table, Key=key, ConsistentRead=True, ProjectionExpression="armed.since",
    )
    assert by_path.get("Item", {}) == {}, (
        f"the unescaped projection armed.since, a path under the Boolean, returned "
        f"{by_path.get('Item')!r}, expected no attributes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
