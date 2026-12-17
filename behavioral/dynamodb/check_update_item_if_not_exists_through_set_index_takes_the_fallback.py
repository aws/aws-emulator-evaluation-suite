"""update-item-if-not-exists-through-set-index-takes-the-fallback."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-through-set-index-takes-the-fallback"
GROUP = "update-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_active(ddb, ctx, table):
    """Read the table's status every 2 s until it is ACTIVE."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never became ACTIVE; last status {status!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """if_not_exists treats a path through a string set's index or a number's member as absent and
    stores the fallback, yet keeps a real list element and a whole stored set.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-inefb-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "crate-3"}}
    stored = {
        **key,
        "colours": {"SS": ["amber", "teal"]},
        "weight": {"N": "42"},
        "stops": {"L": [{"S": "depot"}, {"S": "dock"}]},
    }
    ddb.put_item(TableName=table, Item=stored)

    fallback = {":fb": {"S": "unset"}}
    resp = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression=(
            "SET fromSet = if_not_exists(colours[0], :fb), "
            "fromNumber = if_not_exists(weight.grams, :fb), "
            "fromList = if_not_exists(stops[1], :fb), "
            "wholeSet = if_not_exists(colours, :fb)"
        ),
        ExpressionAttributeValues=fallback,
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    expected_new = {
        "fromSet": {"S": "unset"},
        "fromNumber": {"S": "unset"},
        "fromList": {"S": "dock"},
        "wholeSet": {"SS": ["amber", "teal"]},
    }
    got_new = {name: value if "SS" not in value else {"SS": sorted(value["SS"])}
               for name, value in resp.items()}
    assert got_new == expected_new, f"UPDATED_NEW returned {resp!r}"

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(item["colours"]["SS"]) == ["amber", "teal"], (
        f"the source string set changed to {item['colours']!r}"
    )
    assert sorted(item["wholeSet"]["SS"]) == ["amber", "teal"], (
        f"if_not_exists over the whole set stored {item['wholeSet']!r}"
    )
    rest = {k: v for k, v in item.items() if k not in ("colours", "wholeSet")}
    assert rest == {
        **key,
        "weight": {"N": "42"},
        "stops": stored["stops"],
        "fromSet": {"S": "unset"},
        "fromNumber": {"S": "unset"},
        "fromList": {"S": "dock"},
    }, f"a consistent read returned {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
