"""batch-write-item-unprocessed-entries-echo-only-the-throttled-table-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-item-unprocessed-entries-echo-only-the-throttled-table-rejected"
GROUP = "batch"
SERVICES = ["dynamodb"]

# About 150 write units per heavy put: a 1-WCU table and its burst run dry within a few calls.
_BODY = "w" * (150 * 1024)
_HEAVY_PER_CALL = 4
_LIGHT_PER_CALL = 2
_MAX_CALLS = 4
_MODE_BUDGET_S = 600.0


def _drop_table(ddb, name: str) -> None:
    """Delete a table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _new_table(ctx, ddb, label: str, provisioned: bool) -> str:
    name = ctx.unique_name(f"sim2real-bwecho-{label}-")
    spec = {
        "TableName": name,
        "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    if provisioned:
        spec["ProvisionedThroughput"] = {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1}
    else:
        spec["BillingMode"] = "PAY_PER_REQUEST"
    ddb.create_table(**spec)
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return name


def _heavy(call: int, slot: int) -> dict:
    return {"pk": {"S": f"heavy-{call}-{slot}"}, "seq": {"N": str(call * 10 + slot)},
            "tag": {"B": bytes([call, slot, 255])}, "body": {"S": _BODY}}


def _light(call: int, slot: int) -> dict:
    return {"pk": {"S": f"light-{call}-{slot}"}, "seq": {"N": str(call * 10 + slot)}}


def _stored(ddb, table: str, pk: str):
    got = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True)
    return got.get("Item")


def _wait_on_demand(ctx, ddb, table: str) -> None:
    """Poll until the table reports PAY_PER_REQUEST and ACTIVE; raise at the deadline."""
    left = ctx.time_left()
    cap = _MODE_BUDGET_S if left is None else max(5.0, min(_MODE_BUDGET_S, left - 120.0))
    deadline = time.monotonic() + cap
    last = None
    pause = 2.0
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        last = (desc["TableStatus"], desc.get("BillingModeSummary", {}).get("BillingMode"))
        if last == ("ACTIVE", "PAY_PER_REQUEST"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table not ACTIVE on demand within {cap:.0f}s; last {last!r}")
        # The mode switch takes minutes; back off to keep the read count small.
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchWriteItem spanning a drained 1-WCU table and an on-demand table answers 200 and
    returns, under the throttled table's name only, exactly the entries it did not write, verbatim.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/bp-switching-capacity-modes.html
    """
    ddb = ctx.client("dynamodb")
    open_table = _new_table(ctx, ddb, "ondemand", provisioned=False)
    tight = _new_table(ctx, ddb, "onewcu", provisioned=True)

    sent_heavy: dict[str, dict] = {}
    sent_light: list[str] = []
    residue: dict | None = None
    for call in range(_MAX_CALLS):
        heavy = [_heavy(call, s) for s in range(_HEAVY_PER_CALL)]
        light = [_light(call, s) for s in range(_LIGHT_PER_CALL)]
        sent_heavy.update({i["pk"]["S"]: i for i in heavy})
        sent_light += [i["pk"]["S"] for i in light]
        out = ddb.batch_write_item(RequestItems={
            tight: [{"PutRequest": {"Item": i}} for i in heavy],
            open_table: [{"PutRequest": {"Item": i}} for i in light],
        })
        left_over = out.get("UnprocessedItems", {})
        assert set(left_over) <= {tight}, (
            f"call {call!r}: UnprocessedItems named tables {sorted(left_over)!r}; only the "
            f"1-WCU table can run out of capacity"
        )
        if left_over:
            residue = left_over
            break
    assert residue is not None, (
        f"{_MAX_CALLS!r} calls each putting {_HEAVY_PER_CALL!r} ~150 KB items into a table "
        f"provisioned at 1 WCU left nothing unprocessed; the write capacity was never enforced"
    )

    entries = residue[tight]
    assert all(set(e) == {"PutRequest"} for e in entries), (
        f"unprocessed entries carried request kinds {[sorted(e) for e in entries]!r}; "
        f"only PutRequest entries were sent"
    )
    echoed = [e["PutRequest"]["Item"] for e in entries]
    echoed_keys = [i["pk"]["S"] for i in echoed]
    assert len(echoed_keys) == len(set(echoed_keys)), f"an entry came back twice: {echoed_keys!r}"
    unknown = [k for k in echoed_keys if k not in sent_heavy]
    assert unknown == [], f"UnprocessedItems held keys that were never sent: {unknown!r}"
    altered = [i["pk"]["S"] for i in echoed if i != sent_heavy[i["pk"]["S"]]]
    assert altered == [], f"unprocessed entries differ from the request entries sent: {altered!r}"

    # Reading 150 KB items at 1 RCU would throttle, so reads wait for on-demand capacity.
    ddb.update_table(TableName=tight, BillingMode="PAY_PER_REQUEST")
    _wait_on_demand(ctx, ddb, tight)

    lost_light = [k for k in sent_light if _stored(ddb, open_table, k) is None]
    assert lost_light == [], f"on-demand table entries were not written: {lost_light!r}"
    written_withheld = [k for k in echoed_keys if _stored(ddb, tight, k) is not None]
    assert written_withheld == [], (
        f"entries reported unprocessed were written anyway: {written_withheld!r}"
    )
    processed = sorted(set(sent_heavy) - set(echoed_keys))
    wrong = [k for k in processed if _stored(ddb, tight, k) != sent_heavy[k]]
    assert wrong == [], f"entries not reported unprocessed are missing or altered: {wrong!r}"

    # The residue map is itself a valid request; with capacity it is accepted whole.
    again = ddb.batch_write_item(RequestItems=residue)
    assert again.get("UnprocessedItems") == {}, (
        f"resending the residue on demand left {len(again.get('UnprocessedItems', {}).get(tight, []))!r}"
        f" entries unprocessed"
    )
    missing = [k for k in echoed_keys if _stored(ddb, tight, k) != sent_heavy[k]]
    assert missing == [], f"resent entries are missing or altered after the resend: {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
