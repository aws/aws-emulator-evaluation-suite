"""update-item-guarded-by-attribute-not-exists-rejected-and-labels-unchanged."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "update-item-guarded-by-attribute-not-exists-rejected-and-labels-unchanged"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_KEY = {"image_name": {"S": "alpha.jpg"}}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem's attribute_not_exists guard rejects ConditionalCheckFailedException with AWS's
    exact message and leaves labels unmodified, while the same update guarded by attribute_exists
    commits and returns the new value — the guard decides the outcome, not the operation."""
    ddb = ctx.client("dynamodb")
    table = _table(ctx, ddb)

    first = {**_KEY, "labels": {"S": "Maroon,Logo"}}
    ddb.put_item(TableName=table, Item=first)
    before = ddb.get_item(TableName=table, Key=_KEY, ConsistentRead=True)["Item"]
    assert before == first, f"setup should store the first upload's row; got {before!r}"

    # Break exactly one thing: guard the update with the condition the handler uses on its put.
    code, message = _error_code_and_message(lambda: ddb.update_item(
        TableName=table, Key=_KEY, UpdateExpression="SET labels = :l",
        ExpressionAttributeValues={":l": {"S": "Navy,Rectangle"}},
        ConditionExpression="attribute_not_exists(image_name)"))
    assert code == "ConditionalCheckFailedException", (
        f"an UpdateItem whose attribute_not_exists guard is violated is rejected with the same "
        f"single-item code as PutItem; got {code!r}"
    )
    assert message == "The conditional request failed", (
        f"the ConditionalCheckFailedException carries AWS's exact message; got {message!r}"
    )

    # The effect is ABSENT: the attribute the expression names is unmodified.
    after = ddb.get_item(TableName=table, Key=_KEY, ConsistentRead=True)["Item"]
    assert after == before, (
        f"the rejected update must leave the row byte-identical; it was {before!r} and is now "
        f"{after!r}"
    )
    assert after["labels"]["S"] == "Maroon,Logo", (
        f"specifically, labels still holds the FIRST upload's value; got {after['labels']!r}"
    )

    # Positive control in the same file: the SAME operation with an update-shaped guard commits, and
    # returns the new value — which is the fix the ground truth recommends.
    updated = ddb.update_item(
        TableName=table, Key=_KEY, UpdateExpression="SET labels = :l",
        ExpressionAttributeValues={":l": {"S": "Navy,Rectangle"}},
        ConditionExpression="attribute_exists(image_name)", ReturnValues="ALL_NEW")
    assert updated["Attributes"]["labels"]["S"] == "Navy,Rectangle", (
        f"ReturnValues=ALL_NEW must echo the post-update item; got {updated.get('Attributes')!r}"
    )
    committed = _poll(lambda: ddb.get_item(TableName=table, Key=_KEY,
                                          ConsistentRead=True)["Item"]["labels"]["S"],
                      lambda v: v == "Navy,Rectangle",
                      description="the labels attribute holds the second upload's value")
    assert committed == "Navy,Rectangle", (
        f"the committed update must be readable; the row reports {committed!r}"
    )
    assert ddb.get_item(TableName=table, Key=_KEY, ConsistentRead=True)["Item"]["image_name"] == \
        _KEY["image_name"], (
        f"the update must not disturb the partition key; got "
        f"{ddb.get_item(TableName=table, Key=_KEY, ConsistentRead=True)['Item']!r}"
    )


# ===== helpers =====
def _error_code_and_message(fn) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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
    name = ctx.unique_name("sim2real-scn-labels-")
    ddb.create_table(TableName=name,
                     AttributeDefinitions=[{"AttributeName": "image_name", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "image_name", "KeyType": "HASH"}],
                     ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
                     Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("dynamodb").delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
