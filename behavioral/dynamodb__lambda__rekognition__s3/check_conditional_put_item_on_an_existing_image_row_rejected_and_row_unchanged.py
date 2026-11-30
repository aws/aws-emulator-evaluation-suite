"""conditional-put-item-on-an-existing-image-row-rejected-and-row-unchanged."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "conditional-put-item-on-an-existing-image-row-rejected-and-row-unchanged"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_KEY = {"image_name": {"S": "alpha.jpg"}}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A second PutItem against a key a PREVIOUS PutItem created, under
    attribute_not_exists(image_name), is rejected with the exact ConditionalCheckFailedException
    message and the OLD item, leaves the row unchanged, and still succeeds on a NEW key."""
    ddb = ctx.client("dynamodb")
    table = _table(ctx, ddb)
    condition = "attribute_not_exists(image_name)"

    # Full setup: the first upload's row really is there, exactly as the handler would have written it.
    first = {**_KEY, "labels": {"S": "Maroon,Logo"}}
    ddb.put_item(TableName=table, Item=first, ConditionExpression=condition)
    before = ddb.get_item(TableName=table, Key=_KEY, ConsistentRead=True)["Item"]
    assert before == first, (
        f"setup should store the first upload's row verbatim; got {before!r}"
    )

    # Break exactly one thing: re-issue the same conditional put with the second upload's labels.
    second = {**_KEY, "labels": {"S": "Navy,Rectangle"}}
    code, message = _error_code_and_message(lambda: ddb.put_item(
        TableName=table, Item=second, ConditionExpression=condition))
    assert code == "ConditionalCheckFailedException", (
        f"a conditional put whose attribute_not_exists guard is violated is rejected "
        f"ConditionalCheckFailedException; got {code!r}"
    )
    assert message == "The conditional request failed", (
        f"expected AWS's exact ConditionalCheckFailedException message, got {message!r}"
    )

    # The effect is ABSENT: the row still holds the FIRST upload's labels. That is the staleness.
    after = ddb.get_item(TableName=table, Key=_KEY, ConsistentRead=True)["Item"]
    assert after == before, (
        f"the rejected put must leave the row byte-identical — this is the stale row the team saw; "
        f"it was {before!r} and is now {after!r}"
    )

    # The error itself can carry the blocking item, which is how a caller learns WHY without a read.
    old = _error_item(lambda: ddb.put_item(TableName=table, Item=second,
                                           ConditionExpression=condition,
                                           ReturnValuesOnConditionCheckFailure="ALL_OLD"))
    assert old == first, (
        f"with ReturnValuesOnConditionCheckFailure=ALL_OLD the ConditionalCheckFailedException "
        f"carries the item that blocked the write; got {old!r}"
    )

    # Positive control in the same file: the SAME expression is satisfied for a key that is absent.
    fresh = {"image_name": {"S": "beta.jpg"}, "labels": {"S": "Navy,Rectangle"}}
    ddb.put_item(TableName=table, Item=fresh, ConditionExpression=condition)
    stored = ddb.get_item(TableName=table, Key={"image_name": {"S": "beta.jpg"}},
                          ConsistentRead=True)["Item"]
    assert stored == fresh, (
        f"the conditional put must succeed for a new key, proving the expression and the table are "
        f"fine and only the existing row suppressed the write; got {stored!r}"
    )
    count = _poll(lambda: _scan_count(ddb, table), lambda c: c == 2,
                  description=f"table {table} holds the two rows")
    assert count == 2, (
        f"the table holds exactly two rows: the stale alpha.jpg and the new beta.jpg; got {count}"
    )


# ===== helpers =====
def _error_code_and_message(fn) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _error_item(fn) -> dict:
    """The `Item` a ConditionalCheckFailedException carries. Raises if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Item")
    raise AssertionError("the conditional put succeeded; real AWS rejects it")


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _table(ctx, ddb) -> str:
    """The labels table: one string partition key, provisioned 5/5."""
    name = ctx.unique_name("sim2real-scn-labels-")
    ddb.create_table(TableName=name,
                     AttributeDefinitions=[{"AttributeName": "image_name", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "image_name", "KeyType": "HASH"}],
                     ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
                     Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("dynamodb").delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _scan_count(ddb, table: str) -> int:
    """PAGINATED: a single Scan reports one page's count, not the table's."""
    total = 0
    for page in ddb.get_paginator("scan").paginate(TableName=table, Select="COUNT"):
        total += page["Count"]
    return total


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
