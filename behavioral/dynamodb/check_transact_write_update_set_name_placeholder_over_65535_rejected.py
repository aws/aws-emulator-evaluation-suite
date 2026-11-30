"""transact-write-update-set-name-placeholder-over-65535-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-update-set-name-placeholder-over-65535-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

LONGEST = 65535


def _refusal(call) -> tuple[str, str]:
    """(code, message) of a call that must be refused; a success raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` and wait until it is gone; an already-absent table is fine."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _set(table: str, key: dict, name: str) -> dict:
    """A one-action transaction setting the attribute ``name`` through the ``#col`` placeholder."""
    return {"Update": {"TableName": table, "Key": key, "UpdateExpression": "SET #col = :v",
                       "ExpressionAttributeNames": {"#col": name},
                       "ExpressionAttributeValues": {":v": {"N": "42"}}}}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A transactional Update setting an attribute named by a 65536-character placeholder value is
    refused and adds nothing; at 65535 characters the item gains exactly that attribute.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txupd-name-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    key = {"pk": {"S": "gauge"}}
    seeded = {**key, "unit": {"S": "kPa"}}
    ddb.put_item(TableName=table, Item=seeded)

    code, message = _refusal(lambda: ddb.transact_write_items(
        TransactItems=[_set(table, key, "w" * (LONGEST + 1))]
    ))
    want_message = (
        f"Attribute name is too large, must be less than {LONGEST + 1} bytes for key #col"
    )
    assert code == "ValidationException", f"a {LONGEST + 1}-character name answered {code!r}"
    assert message == want_message, (
        f"the refusal's message ({len(message)} chars) was {message[:300]!r}, expected {want_message!r}"
    )
    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == seeded, (
        f"the refused update changed the item; attribute name lengths now "
        f"{sorted(len(k) for k in (kept or {}))!r}"
    )

    longest = "w" * LONGEST
    ddb.transact_write_items(TransactItems=[_set(table, key, longest)])
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert after == {**seeded, longest: {"N": "42"}}, (
        f"the accepted update left attribute name lengths {sorted(len(k) for k in (after or {}))!r}"
        f" and value {(after or {}).get(longest)!r}, expected the seeded item plus one "
        f"{LONGEST}-character attribute holding 42"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
