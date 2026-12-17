"""consistent-scan-resumed-after-writes-between-pages-reflects-them-and-not-a-refused-one."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'consistent-scan-resumed-after-writes-between-pages-reflects-them-and-not-a-refused-one'
GROUP = 'read-consistency'
SERVICES = ['dynamodb']

_KEYS = [f"row-{n:02d}" for n in range(8)]
_PAGE = 3
_CONDITION_FAILED = "The conditional request failed"


def _refused(fn) -> ClientError:
    """The ClientError ``fn`` raises; a call AWS accepts fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the write was expected to be refused, but it returned {answer!r}")


def _teardown_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _wait_active(ddb, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table status was {status!r} after {budget_s:.0f}s, not ACTIVE")
        time.sleep(2)


def _rest_of_scan(ddb, name: str, cursor: dict) -> tuple[list[int], dict[str, str]]:
    """Resume a strongly consistent Scan from ``cursor`` to its end: page sizes and pk -> n."""
    sizes: list[int] = []
    found: dict[str, str] = {}
    request = {"TableName": name, "ConsistentRead": True, "Limit": _PAGE,
               "ExclusiveStartKey": cursor}
    for _ in range(10):
        page = ddb.scan(**request)
        sizes.append(len(page["Items"]))
        for item in page["Items"]:
            pk = item["pk"]["S"]
            assert pk not in found, f"{pk!r} was returned twice by the resumed scan; pages {sizes!r}"
            found[pk] = item["n"]["N"]
        nxt = page.get("LastEvaluatedKey")
        if not nxt:
            return sizes, found
        request["ExclusiveStartKey"] = nxt
    raise AssertionError(f"the resumed scan still returned a LastEvaluatedKey after pages {sizes!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each page of a strongly consistent Scan reflects writes completed before that page's request:
    after page one, an update and a delete of unread items show on the resumed pages, while a
    refused conditional update of another unread item leaves it unchanged until a true one lands.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Scan.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ConditionExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-midscan-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _teardown_table(ddb, name))
    _wait_active(ddb, table, 240.0)

    for pk in _KEYS:
        ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "n": {"N": "1"}})

    first = ddb.scan(TableName=table, ConsistentRead=True, Limit=_PAGE)
    first_keys = [item["pk"]["S"] for item in first["Items"]]
    assert len(first_keys) == _PAGE, f"first page held {len(first_keys)} items, expected {_PAGE}"
    cursor = first.get("LastEvaluatedKey")
    assert cursor == {"pk": {"S": first_keys[-1]}}, (
        f"first page cursor was {cursor!r}, expected the key of its last item {first_keys[-1]!r}"
    )
    unread = sorted(set(_KEYS) - set(first_keys))
    bumped, removed, guarded = unread[0], unread[1], unread[2]
    already_read = first_keys[0]

    # Between the pages: two writes that complete, one on an item already returned.
    ddb.update_item(
        TableName=table, Key={"pk": {"S": bumped}}, UpdateExpression="SET n = :to",
        ConditionExpression="n = :from",
        ExpressionAttributeValues={":to": {"N": "7"}, ":from": {"N": "1"}},
    )
    ddb.delete_item(TableName=table, Key={"pk": {"S": removed}})
    ddb.update_item(
        TableName=table, Key={"pk": {"S": already_read}}, UpdateExpression="SET n = :to",
        ExpressionAttributeValues={":to": {"N": "50"}},
    )

    # And one refused: the condition names a value the item does not hold.
    def guarded_update():
        return ddb.update_item(
            TableName=table, Key={"pk": {"S": guarded}}, UpdateExpression="SET n = :to",
            ConditionExpression="n = :from",
            ExpressionAttributeValues={":to": {"N": "99"}, ":from": {"N": "2"}},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    err = _refused(guarded_update)
    got = (err.response["Error"]["Code"], err.response["Error"].get("Message"))
    assert got == ("ConditionalCheckFailedException", _CONDITION_FAILED), (
        f"refused update answered {got!r}"
    )
    assert err.response.get("Item") == {"pk": {"S": guarded}, "n": {"N": "1"}}, (
        f"ALL_OLD of the refused update was {err.response.get('Item')!r}, expected n=1"
    )

    sizes, rest = _rest_of_scan(ddb, table, cursor)
    assert all(size <= _PAGE for size in sizes), f"a resumed page exceeded Limit {_PAGE}: {sizes!r}"
    expected = {pk: "1" for pk in unread if pk != removed}
    expected[bumped] = "7"
    assert rest == expected, (
        f"resumed consistent scan returned {rest!r}; expected {expected!r} "
        f"({bumped!r} raised to 7, {removed!r} gone, {guarded!r} still 1, no first-page item)"
    )

    # Make the condition true, then the identical refused update goes through.
    ddb.update_item(
        TableName=table, Key={"pk": {"S": guarded}}, UpdateExpression="SET n = :two",
        ExpressionAttributeValues={":two": {"N": "2"}},
    )
    guarded_update()
    after = ddb.get_item(TableName=table, Key={"pk": {"S": guarded}}, ConsistentRead=True)
    assert after.get("Item") == {"pk": {"S": guarded}, "n": {"N": "99"}}, (
        f"after the condition held, {guarded!r} read back {after.get('Item')!r}, expected n=99"
    )

    whole: dict[str, str] = {}
    request: dict = {"TableName": table, "ConsistentRead": True}
    for _ in range(10):
        page = ddb.scan(**request)
        whole.update({item["pk"]["S"]: item["n"]["N"] for item in page["Items"]})
        if not page.get("LastEvaluatedKey"):
            break
        request["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    else:
        raise AssertionError("the full consistent scan never reached its last page")
    final = {pk: "1" for pk in _KEYS if pk != removed}
    final.update({bumped: "7", guarded: "99", already_read: "50"})
    assert whole == final, f"full consistent scan returned {whole!r}, expected {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
