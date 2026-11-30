"""ddb-update-remove-of-partition-key-rejected-validationexception."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-update-remove-of-partition-key-rejected-validationexception"
GROUP = "surgical-mutation"
SERVICES = ["dynamodb"]

_ITEM = {
    "id": "PROD-EC2-063",
    "name": "search-indexer",
    "environment": "production",
    "created_by": "platform",
    "ec2_instance_id": "i-0ddd4",
    "ec2_instance_type": "r5.large",
}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A REMOVE naming the partition key is rejected and the item survives entirely intact.

    The rejection must be atomic: no other attribute in the same REMOVE is stripped, and the
    same expression without the key attribute then succeeds.
    """
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-scn-atomic-")
    ddb.create_table(
        TableName=table,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=table))
    _poll_until(
        lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
        lambda s: s == "ACTIVE",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"table {table} reaches ACTIVE",
    )

    # --- full setup, verified before anything is broken.
    ddb.put_item(TableName=table, Item={k: {"S": v} for k, v in _ITEM.items()})
    before = ddb.get_item(
        TableName=table, Key={"id": {"S": _ITEM["id"]}}, ConsistentRead=True
    )["Item"]
    assert before == {k: {"S": v} for k, v in _ITEM.items()}, (
        f"setup did not store the record faithfully: {before!r}"
    )

    # --- break exactly one thing: add the partition key to an otherwise valid REMOVE list.
    code, message = _error(
        lambda: ddb.update_item(
            TableName=table,
            Key={"id": {"S": _ITEM["id"]}},
            UpdateExpression="REMOVE ec2_instance_id, ec2_instance_type, id",
        )
    )
    assert code == "ValidationException", (
        f"a REMOVE naming the partition key must be rejected ValidationException, got {code!r} "
        f"({message!r})"
    )
    expected = (
        "One or more parameter values were invalid: Cannot update attribute id. "
        "This attribute is part of the key"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    # --- the effect is absent, and absent ATOMICALLY: not one of the three attributes moved.
    after = ddb.get_item(
        TableName=table, Key={"id": {"S": _ITEM["id"]}}, ConsistentRead=True
    )["Item"]
    assert after == before, (
        f"the rejected expression was applied in part: the item went from {before!r} to {after!r}. "
        f"An UpdateItem that validates one clause at a time and stops is not atomic"
    )

    # --- the positive control: the same expression without the key attribute succeeds.
    resp = ddb.update_item(
        TableName=table,
        Key={"id": {"S": _ITEM["id"]}},
        UpdateExpression="REMOVE ec2_instance_id, ec2_instance_type",
        ReturnValues="ALL_NEW",
    )
    attrs = resp["Attributes"]
    assert set(attrs) == {"id", "name", "environment", "created_by"}, (
        f"the control REMOVE should leave exactly the key plus the three preserved attributes, "
        f"ALL_NEW reports {sorted(attrs)!r} -- so the REMOVE machinery works and only naming the "
        f"key was ever rejected"
    )
    assert attrs["id"] == {"S": _ITEM["id"]}, (
        f"the partition key must survive the control update: {attrs.get('id')!r}"
    )


def _error(fn) -> tuple:
    """Return the AWS error (code, message) fn() raises; raise if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the result; raise on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
