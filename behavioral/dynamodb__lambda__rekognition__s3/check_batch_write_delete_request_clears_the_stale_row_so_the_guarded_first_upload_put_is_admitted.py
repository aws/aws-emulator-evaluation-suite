"""batch-write-delete-request-clears-the-stale-row-so-the-guarded-first-upload-put-is-admitted."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "batch-write-delete-request-clears-the-stale-row-so-the-guarded-first-upload-put-is-admitted"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_KEY = {"image_name": {"S": "alpha.jpg"}}
_GUARD = "attribute_not_exists(image_name)"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A first-upload guard refuses a re-upload while the stale row exists; a BatchWriteItem DeleteRequest
    clears the row unconditionally, after which the identical guarded PutItem is admitted and stores new labels."""
    ddb = ctx.client("dynamodb")
    table = _table(ctx, ddb)
    stale = {**_KEY, "labels": {"S": "Maroon,Logo"}}
    ddb.put_item(TableName=table, Item=stale, ConditionExpression=_GUARD)
    assert _read(ddb, table, _KEY) == stale, (
        f"control: the guarded first upload should store {stale!r}, read {_read(ddb, table, _KEY)!r}"
    )

    fresh = {**_KEY, "labels": {"S": "Navy,Rectangle"}}
    got = _error(lambda: ddb.put_item(TableName=table, Item=fresh, ConditionExpression=_GUARD))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"the guarded re-upload over the stale row should be refused, got {got!r}"
    )
    assert _read(ddb, table, _KEY) == stale, (
        f"the refused re-upload must leave the stale row, read {_read(ddb, table, _KEY)!r}"
    )

    resp = ddb.batch_write_item(RequestItems={table: [{"DeleteRequest": {"Key": _KEY}}]})
    assert resp["UnprocessedItems"] == {}, (
        f"a one-request batch is fully processed; UnprocessedItems is {resp['UnprocessedItems']!r}"
    )
    assert _read(ddb, table, _KEY) is None, (
        f"the batch DeleteRequest should remove the stale row, read {_read(ddb, table, _KEY)!r}"
    )

    ddb.put_item(TableName=table, Item=fresh, ConditionExpression=_GUARD)
    assert _read(ddb, table, _KEY) == fresh, (
        f"the identical guarded put should now store {fresh!r}, read {_read(ddb, table, _KEY)!r}"
    )


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-scn-labels-")
    ddb.create_table(TableName=name,
                     AttributeDefinitions=[{"AttributeName": "image_name", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "image_name", "KeyType": "HASH"}],
                     ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
                     Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("dynamodb").delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _read(ddb, table: str, key: dict):
    """The item at key by a strongly consistent GetItem, or None when there is none."""
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
