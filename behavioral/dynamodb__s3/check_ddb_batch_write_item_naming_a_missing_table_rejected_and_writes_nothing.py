"""ddb-batch-write-item-naming-a-missing-table-rejected-and-writes-nothing."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-batch-write-item-naming-a-missing-table-rejected-and-writes-nothing"
GROUP = "derived-schema"
SERVICES = ["dynamodb"]

_ROWS = [(f"D{i:03d}", f"M{i % 4:02d}") for i in range(6)]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One BatchWriteItem loading rows into two tables is refused ResourceNotFoundException when one
    table does not exist, and writes none of the rows to the table that does; once that table exists
    the identical request loads both, so a per-file loader cannot half-load a batch."""
    ddb = ctx.client("dynamodb")
    deals = ctx.unique_name("sim2real-scn-deals-")
    merchants = ctx.unique_name("sim2real-scn-merchants-")
    _create_table(ctx, ddb, deals)

    # Positive control: a well-formed batch naming only the existing table is accepted. A table
    # the waiter just reported ACTIVE can still answer a data-plane call with ResourceNotFoundException
    # for a few seconds, so this retries until BatchWriteItem itself admits the table -- without it,
    # the refusal below could be this propagation delay rather than the missing merchants table.
    control = {"deal_id": {"S": "ctl-000"}, "merchant_id": {"S": "ctl-merchant"}}
    control_deadline = time.monotonic() + 30.0
    while True:
        try:
            resp = ddb.batch_write_item(RequestItems={deals: [{"PutRequest": {"Item": control}}]})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > control_deadline:
                raise
            time.sleep(1.0)
    assert resp["UnprocessedItems"] == {}, f"the control batch left {resp['UnprocessedItems']!r}"

    request = {
        deals: [{"PutRequest": {"Item": {"deal_id": {"S": d}, "merchant_id": {"S": m}}}}
                for d, m in _ROWS],
        merchants: [{"PutRequest": {"Item": {"deal_id": {"S": m}, "merchant_id": {"S": "self"}}}}
                    for m in sorted({m for _, m in _ROWS})],
    }
    got = _error(lambda: ddb.batch_write_item(RequestItems=request))
    expected = ("ResourceNotFoundException", "Requested resource not found")
    assert got == expected, f"BatchWriteItem naming a missing table: expected {expected!r}, got {got!r}"
    held = _scan_count(ddb, deals)
    assert held == 1, (
        f"the refused batch left {held} rows in the existing table {deals!r}, expected only the "
        f"control item -- none of the rejected batch's rows may land"
    )

    _create_table(ctx, ddb, merchants)
    # merchants can answer the same transient ResourceNotFoundException the control write guarded
    # against; retry the identical pending batch on that code instead of letting it raise here.
    pending = request
    deadline = time.monotonic() + 60.0
    while pending:
        try:
            pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"UnprocessedItems still pending after 60s: {list(pending)!r}")
        if pending:
            time.sleep(1.0)
    for table, want in ((deals, len(_ROWS) + 1), (merchants, len(request[merchants]))):
        count = _scan_count(ddb, table)
        assert count == want, f"{table!r} holds {count} items after the accepted batch, expected {want}"


def _error(fn):
    """(code, message) of the refusal; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("BatchWriteItem succeeded; a request naming a missing table is refused")


def _scan_count(ddb, table: str) -> int:
    """Strongly consistent item count over every page."""
    total, kwargs = 0, {"TableName": table, "Select": "COUNT", "ConsistentRead": True}
    while True:
        page = ddb.scan(**kwargs)
        total += page["Count"]
        if "LastEvaluatedKey" not in page:
            return total
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _create_table(ctx, ddb, name: str) -> None:
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "deal_id", "AttributeType": "S"},
                              {"AttributeName": "merchant_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "deal_id", "KeyType": "HASH"},
                   {"AttributeName": "merchant_id", "KeyType": "RANGE"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _delete_table(ddb, name: str) -> None:
    """Delete the table once it can be deleted; only ResourceNotFoundException means gone."""
    try:
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
