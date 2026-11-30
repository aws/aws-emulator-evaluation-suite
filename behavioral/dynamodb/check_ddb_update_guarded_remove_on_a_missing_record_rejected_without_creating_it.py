"""ddb-update-guarded-remove-on-a-missing-record-rejected-without-creating-it."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-update-guarded-remove-on-a-missing-record-rejected-without-creating-it"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_SEED = [
    {"id": "PROD-EC2-015", "name": "orders-api", "environment": "production",
     "created_by": "platform", "ec2_instance_id": "i-0aaa1", "ec2_instance_type": "m5.large"},
    {"id": "PROD-EC2-027", "name": "billing-worker", "environment": "staging",
     "created_by": "platform", "ec2_instance_id": "i-0bbb2", "ec2_instance_type": "c5.xlarge"},
    {"id": "PROD-LAMBDA-002", "name": "thumbnailer", "environment": "production",
     "created_by": "media"},
]
_STRIP = "REMOVE ec2_instance_id, ec2_instance_type"
_GUARD = "attribute_exists(id)"
_MISSING = "PROD-EC2-099"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A REMOVE guarded by attribute_exists(id) on an unknown id fails ConditionalCheckFailedException and creates no item.

    The same guarded strip succeeds on a stored record, and on a record without the attributes it is a no-op.
    """
    ddb = ctx.client("dynamodb")
    table = _make_table(ctx)

    def strip(rid: str) -> dict:
        return ddb.update_item(TableName=table, Key={"id": {"S": rid}}, UpdateExpression=_STRIP,
                               ConditionExpression=_GUARD, ReturnValues="UPDATED_OLD")

    # Positive control: the guarded strip on a stored record removes and reports both attributes.
    old = strip("PROD-EC2-015").get("Attributes")
    assert old == {"ec2_instance_id": {"S": "i-0aaa1"}, "ec2_instance_type": {"S": "m5.large"}}, (
        f"UPDATED_OLD of the guarded strip on PROD-EC2-015 reported {old!r}, expected the two "
        f"removed attributes with their stored values"
    )

    # Refusal: the same call on an id that was never written.
    got = _error(lambda: strip(_MISSING))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"the guarded strip on unknown id {_MISSING!r} raised {got!r}, expected "
        f"('ConditionalCheckFailedException', 'The conditional request failed')"
    )
    phantom = ddb.get_item(TableName=table, Key={"id": {"S": _MISSING}}, ConsistentRead=True)
    assert "Item" not in phantom, (
        f"the refused update still created {_MISSING!r}: GetItem returned {phantom['Item']!r}"
    )
    assert _all_ids(ddb, table) == sorted(i["id"] for i in _SEED), (
        f"the table holds {_all_ids(ddb, table)!r} after the refusal, expected only the seeded ids"
    )

    # A stored record without the attributes: the guard passes and REMOVE changes nothing.
    noop = strip("PROD-LAMBDA-002")
    assert "Attributes" not in noop, (
        f"UPDATED_OLD on a record lacking both attributes reported {noop.get('Attributes')!r}; "
        f"nothing was removed, so no attributes are returned"
    )
    lam = ddb.get_item(TableName=table, Key={"id": {"S": "PROD-LAMBDA-002"}}, ConsistentRead=True)["Item"]
    assert lam == {k: {"S": v} for k, v in _SEED[2].items()}, (
        f"the record without ec2 attributes changed to {lam!r}"
    )

    # Restore: once the record exists, the identical call succeeds.
    ddb.put_item(TableName=table, Item={"id": {"S": _MISSING}, "name": {"S": "late-joiner"},
                                        "ec2_instance_id": {"S": "i-0ddd4"},
                                        "ec2_instance_type": {"S": "t3.small"}})
    restored = strip(_MISSING).get("Attributes")
    assert restored == {"ec2_instance_id": {"S": "i-0ddd4"}, "ec2_instance_type": {"S": "t3.small"}}, (
        f"the identical guarded strip on the now-stored {_MISSING!r} reported {restored!r}"
    )
    after = ddb.get_item(TableName=table, Key={"id": {"S": _MISSING}}, ConsistentRead=True)["Item"]
    assert after == {"id": {"S": _MISSING}, "name": {"S": "late-joiner"}}, (
        f"{_MISSING!r} reads back as {after!r} after the strip, expected id and name only"
    )


def _make_table(ctx) -> str:
    """A fresh on-demand table keyed by id, seeded with the three records."""
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-scn-servers-")
    ddb.create_table(
        TableName=table,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    for item in _SEED:
        ddb.put_item(TableName=table, Item={k: {"S": v} for k, v in item.items()})
    return table


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises. RAISES when the call unexpectedly succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call SUCCEEDED; a guarded update of a missing item must be refused")


def _all_ids(ddb, table: str) -> list:
    """Every id in the table, from a paginated strongly consistent scan."""
    ids, kwargs = [], {"TableName": table, "ProjectionExpression": "id", "ConsistentRead": True}
    while True:
        resp = ddb.scan(**kwargs)
        ids.extend(i["id"]["S"] for i in resp["Items"])
        if "LastEvaluatedKey" not in resp:
            return sorted(ids)
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
