"""consistent-scan-pages-hold-writes-just-made-and-omit-a-refused-conditional-write."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'consistent-scan-pages-hold-writes-just-made-and-omit-a-refused-conditional-write'
GROUP = 'read-consistency'
SERVICES = ['dynamodb']

_REFUSED = "The conditional request failed"


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; a call that goes through is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the conditional write was expected to be refused, yet it returned {answer!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _await_active(ddb, name: str, budget_s: float, cap_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            if budget_s < cap_s:
                raise TimeoutError(
                    f"table stayed {status!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"table stayed {status!r} past {budget_s:.0f}s")
        time.sleep(2)


def _strong_scan_by_pages(ddb, name: str) -> tuple[list[int], dict[str, str]]:
    """Every page of a strongly consistent Scan at Limit=2: page sizes and the pk -> qty map."""
    sizes: list[int] = []
    seen: dict[str, str] = {}
    request = {"TableName": name, "ConsistentRead": True, "Limit": 2}
    for _ in range(12):
        page = ddb.scan(**request)
        sizes.append(len(page["Items"]))
        for item in page["Items"]:
            key = item["pk"]["S"]
            assert key not in seen, f"key {key!r} came back on two pages; page sizes so far {sizes!r}"
            seen[key] = item["qty"]["N"]
        cursor = page.get("LastEvaluatedKey")
        if not cursor:
            return sizes, seen
        request["ExclusiveStartKey"] = cursor
    raise AssertionError(f"the scan was still issuing a LastEvaluatedKey after pages {sizes!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A strongly consistent Scan, read page by page, holds every write completed just before it
    (update, delete, put) and none of the two conditional writes DynamoDB refused.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Scan.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-strongscan-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    _await_active(ddb, table, _budget_s(ctx, 240.0, 60), 240.0)

    for label in ("apple", "birch", "cedar", "dune", "ember"):
        ddb.put_item(TableName=table, Item={"pk": {"S": label}, "qty": {"N": "10"}})

    # Writes that complete: one update, one delete and one new item, each behind a true condition.
    ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "apple"}},
        UpdateExpression="SET qty = qty + :step",
        ConditionExpression="qty = :was",
        ExpressionAttributeValues={":step": {"N": "5"}, ":was": {"N": "10"}},
    )
    ddb.delete_item(
        TableName=table, Key={"pk": {"S": "birch"}}, ConditionExpression="attribute_exists(pk)"
    )
    ddb.put_item(
        TableName=table,
        Item={"pk": {"S": "fjord"}, "qty": {"N": "3"}},
        ConditionExpression="attribute_not_exists(pk)",
    )

    # Writes that are refused: an update whose condition names a value the item does not hold,
    # and a put that requires an item which was never written.
    bad_update = _refusal(lambda: ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "cedar"}},
        UpdateExpression="SET qty = :big",
        ConditionExpression="qty = :guess",
        ExpressionAttributeValues={":big": {"N": "999"}, ":guess": {"N": "11"}},
        ReturnValuesOnConditionCheckFailure="ALL_OLD",
    ))
    code = bad_update.response["Error"]["Code"]
    message = bad_update.response["Error"].get("Message")
    assert code == "ConditionalCheckFailedException", f"refused update answered {code!r}"
    assert message == _REFUSED, f"refused update message was {message!r}, expected {_REFUSED!r}"
    old = bad_update.response.get("Item")
    assert old == {"pk": {"S": "cedar"}, "qty": {"N": "10"}}, (
        f"ALL_OLD on the refused update returned {old!r}, expected cedar with qty 10"
    )

    bad_put = _refusal(lambda: ddb.put_item(
        TableName=table,
        Item={"pk": {"S": "ghost"}, "qty": {"N": "1"}},
        ConditionExpression="attribute_exists(pk)",
    ))
    code = bad_put.response["Error"]["Code"]
    message = bad_put.response["Error"].get("Message")
    assert code == "ConditionalCheckFailedException", f"refused put answered {code!r}"
    assert message == _REFUSED, f"refused put message was {message!r}, expected {_REFUSED!r}"

    sizes, seen = _strong_scan_by_pages(ddb, table)
    assert all(n <= 2 for n in sizes), f"a page held more items than Limit=2: {sizes!r}"
    assert seen == {"apple": "15", "cedar": "10", "dune": "10", "ember": "10", "fjord": "3"}, (
        f"strongly consistent scan returned {seen!r}; expected apple raised to 15, birch gone, "
        "fjord present, cedar untouched and no ghost item"
    )
    assert sum(sizes) == 5, f"pages {sizes!r} do not add up to the 5 live items"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
