"""put-item-sent-while-table-creating-is-stored-only-if-accepted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-sent-while-table-creating-is-stored-only-if-accepted"
GROUP = "lifecycle"
SERVICES = ["dynamodb"]


def _budget(ctx, want_s: float) -> float:
    """``want_s``, cut down to what the runner still allows, minus a margin for the failure report."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 10.0))


def _remover(ddb, table: str):
    """Deletes ``table`` and waits until DescribeTable no longer finds it; other errors raise."""

    def remove() -> None:
        for attempt in range(6):
            try:
                ddb.delete_table(TableName=table)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                # A table still CREATING refuses the delete; back off and send it again.
                if code != "ResourceInUseException" or attempt == 5:
                    raise
            time.sleep(2 * 2 ** attempt)
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    return remove


def _status_until_active(ctx, ddb, table: str) -> str:
    """Polls DescribeTable until the table reads ACTIVE or the budget runs out; returns the last status."""
    deadline = time.monotonic() + _budget(ctx, 180.0)
    status = "UNSEEN"
    while True:
        try:
            status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        except ClientError as exc:
            # A table created a moment ago can still read as not found.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            status = "UNSEEN"
        if status == "ACTIVE" or time.monotonic() >= deadline:
            return status
        time.sleep(1)


def _put_once_writable(ddb, table: str, item: dict) -> None:
    """PutItem, resent with backoff while the freshly ACTIVE table still answers not found."""
    for attempt in range(8):
        try:
            ddb.put_item(TableName=table, Item=item)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            pending = (err["Code"], err["Message"]) == ("ResourceNotFoundException", "Requested resource not found")
            if not pending or attempt == 7:
                raise AssertionError(
                    f"PutItem on the ACTIVE table was refused {attempt + 1} time(s), last with "
                    f"{(err['Code'], err['Message'])!r}"
                ) from exc
        time.sleep(min(1.0 * 2 ** attempt, 8.0))


def _read(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutItem sent right after CreateTable is either refused as not found and never stored, or
    accepted and readable; once DescribeTable reads ACTIVE a write is accepted and readable.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CreateTable.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ctpw-")

    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_remover(ddb, table))
    first = created["TableDescription"]["TableStatus"]
    assert first in ("CREATING", "ACTIVE"), f"CreateTable answered TableStatus={first!r}"

    early = {"pk": {"S": "sent-before-active"}, "note": {"S": "early"}}
    try:
        ddb.put_item(TableName=table, Item=early)
        refusal = None
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])

    status = _status_until_active(ctx, ddb, table)
    assert status == "ACTIVE", f"the table read {status!r} when the wait for ACTIVE ran out"

    late = {"pk": {"S": "sent-after-active"}, "note": {"S": "late"}}
    _put_once_writable(ddb, table, late)
    got_late = _read(ddb, table, "sent-after-active")
    assert got_late == late, f"the item written once ACTIVE read back as {got_late!r}, expected {late!r}"

    got_early = _read(ddb, table, "sent-before-active")
    if refusal is None:
        assert got_early == early, f"the accepted early write read back as {got_early!r}, expected {early!r}"
        expected_keys = {"sent-before-active", "sent-after-active"}
    else:
        assert refusal == ("ResourceNotFoundException", "Requested resource not found"), (
            f"the PutItem sent while the table was being created was refused with {refusal!r}"
        )
        assert got_early is None, f"the refused early write was stored anyway: {got_early!r}"
        expected_keys = {"sent-after-active"}

    pages = ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
    keys = {item["pk"]["S"] for page in pages for item in page["Items"]}
    assert keys == expected_keys, f"a consistent Scan held keys {sorted(keys)!r}, expected {sorted(expected_keys)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
