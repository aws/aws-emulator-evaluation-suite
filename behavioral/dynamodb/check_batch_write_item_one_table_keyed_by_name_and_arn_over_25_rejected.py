"""batch-write-item-one-table-keyed-by-name-and-arn-over-25-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-item-one-table-keyed-by-name-and-arn-over-25-rejected"
GROUP = "batch"
SERVICES = ["dynamodb"]

_TOO_MANY = "Too many items requested for the BatchWriteItem call"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(Error.Code, Error.Message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _put(pk):
    return {"PutRequest": {"Item": {"pk": {"S": pk}, "tag": {"S": "w"}}}}


def _stored(ddb, table):
    """Every partition key the table holds, read with a strongly consistent paginated Scan."""
    keys = []
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        keys += [item["pk"]["S"] for item in page["Items"]]
    return sorted(keys)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """When one table is keyed by both its name and its ARN, only one entry is applied, in full,
    yet both count toward the 25-request cap: 12+13 lands one entry's keys and charges only them,
    and 13+13 is refused and writes nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-bwi-twokeys-")
    created = ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    arn = created["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # Limit neighbour: 12 entries under the name and 13 under the ARN make 25 requests.
    by_name = [f"name-{i:02d}" for i in range(12)]
    by_arn = [f"arn-{i:02d}" for i in range(13)]
    accepted = ddb.batch_write_item(
        RequestItems={name: [_put(k) for k in by_name], arn: [_put(k) for k in by_arn]},
        ReturnConsumedCapacity="TOTAL",
    )
    assert accepted.get("UnprocessedItems") == {}, (
        f"a 25-request call left UnprocessedItems {accepted.get('UnprocessedItems')!r}"
    )
    after_control = _stored(ddb, name)
    assert after_control in (by_name, by_arn), (
        f"the table holds {after_control!r}; expected exactly one entry's keys, either the 12 "
        f"name-keyed ones or the 13 ARN-keyed ones, never both or a mix"
    )
    winner_key = name if after_control == by_name else arn
    consumed = accepted.get("ConsumedCapacity")
    expected_consumed = [{"TableName": winner_key, "CapacityUnits": float(len(after_control))}]
    assert consumed == expected_consumed, (
        f"ConsumedCapacity was {consumed!r}; expected one entry under the applied entry's key form "
        f"charging its {len(after_control)!r} one-unit puts"
    )

    # One past the cap: 13 + 13 is 26 requests, even though only 13 would be applied.
    over_name = [f"over-name-{i:02d}" for i in range(13)]
    over_arn = [f"over-arn-{i:02d}" for i in range(13)]
    code, msg = _refusal(lambda: ddb.batch_write_item(RequestItems={
        name: [_put(k) for k in over_name], arn: [_put(k) for k in over_arn]}))
    assert (code, msg) == ("ValidationException", _TOO_MANY), (
        f"13 requests under the name plus 13 under the ARN answered {code!r} {msg!r}; "
        f"expected ValidationException {_TOO_MANY!r}"
    )
    after_over = _stored(ddb, name)
    assert after_over == after_control, (
        f"the refused 26-request call changed the table to {after_over!r}; "
        f"expected {after_control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
