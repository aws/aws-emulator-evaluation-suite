"""transact-write-put-condition-name-placeholder-over-65535-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-put-condition-name-placeholder-over-65535-rejected"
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


def _put(table: str, item: dict, condition: str, name: str) -> dict:
    """A one-action transaction putting ``item`` under ``condition`` with ``#attr`` -> ``name``."""
    return {"Put": {"TableName": table, "Item": item, "ConditionExpression": condition,
                    "ExpressionAttributeNames": {"#attr": name}}}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A transactional Put whose condition names a 65536-character attribute is refused and writes
    nothing; at 65535 characters the placeholder resolves to the stored attribute and the Put lands.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txput-name-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    at_limit = "q" * LONGEST
    past_limit = "q" * (LONGEST + 1)
    key = {"pk": {"S": "ledger"}}
    seeded = {**key, at_limit: {"S": "marker"}, "phase": {"S": "seeded"}}
    ddb.put_item(TableName=table, Item=seeded)

    # attribute_not_exists holds for the longer name, so a target that accepts it would overwrite.
    code, message = _refusal(lambda: ddb.transact_write_items(TransactItems=[
        _put(table, {**key, "phase": {"S": "overwritten"}}, "attribute_not_exists(#attr)",
             past_limit),
    ]))
    want_message = (
        f"Attribute name is too large, must be less than {LONGEST + 1} bytes for key #attr"
    )
    assert code == "ValidationException", f"a {LONGEST + 1}-character name answered {code!r}"
    assert message == want_message, (
        f"the refusal's message ({len(message)} chars) was {message[:300]!r}, expected {want_message!r}"
    )
    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == seeded, (
        f"the refused transaction changed the item; phase is now {(kept or {}).get('phase')!r}"
    )

    ddb.transact_write_items(TransactItems=[
        _put(table, {**key, "phase": {"S": "replaced"}}, "attribute_exists(#attr)", at_limit),
    ])
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert after == {**key, "phase": {"S": "replaced"}}, (
        f"the accepted Put should replace the whole item; read back keys "
        f"{sorted(len(k) for k in (after or {}))!r} by length and phase {(after or {}).get('phase')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
