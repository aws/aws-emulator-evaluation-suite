"""create-table-sse-type-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-sse-type-outside-enum-rejected"
GROUP = "encryption"
SERVICES = ["dynamodb"]

_KEYS = {
    "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
    "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
    "BillingMode": "PAY_PER_REQUEST",
}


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTable refuses an SSEType outside its enum (the lower-case 'kms' included) and makes
    no table, while the same request without SSEType makes a table that stores and serves items.
    """
    ddb = ctx.client("dynamodb")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    accepted = ctx.unique_name("sim2real-sse-ok-")
    ddb.create_table(TableName=accepted, SSESpecification={"Enabled": False}, Tags=tag, **_KEYS)
    ctx.on_cleanup(lambda: _drop_table(ddb, accepted))
    ddb.get_waiter("table_exists").wait(
        TableName=accepted, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    ddb.put_item(TableName=accepted, Item={"pk": {"S": "probe"}, "body": {"S": "stored"}})
    read = ddb.get_item(TableName=accepted, Key={"pk": {"S": "probe"}}, ConsistentRead=True)
    assert read.get("Item") == {"pk": {"S": "probe"}, "body": {"S": "stored"}}, (
        f"the control table served {read.get('Item')!r} for the item just written"
    )

    refused = ctx.unique_name("sim2real-sse-bad-")
    # Registered first: a target that wrongly accepts the request has made a table to remove.
    ctx.on_cleanup(lambda: _drop_table(ddb, refused))
    got = _refusal(lambda: ddb.create_table(
        TableName=refused, SSESpecification={"Enabled": False, "SSEType": "kms"},
        Tags=tag, **_KEYS,
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'kms' at 'sSESpecification.sSEType' failed to "
        "satisfy constraint: Member must satisfy enum value set: [AES256, KMS]",
    )
    assert got == want, f"CreateTable with SSEType 'kms' answered {got!r}, expected {want!r}"

    missing = _refusal(lambda: ddb.describe_table(TableName=refused))
    assert missing == (
        "ResourceNotFoundException", f"Requested resource not found: Table: {refused} not found"
    ), f"the refused table should not exist; DescribeTable answered {missing!r}"

    status = ddb.describe_table(TableName=accepted)["Table"]["TableStatus"]
    assert status == "ACTIVE", f"the control table is {status!r} after the refusal, not ACTIVE"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
