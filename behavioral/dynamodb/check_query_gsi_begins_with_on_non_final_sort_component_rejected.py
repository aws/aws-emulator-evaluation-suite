"""query-gsi-begins-with-on-non-final-sort-component-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-gsi-begins-with-on-non-final-sort-component-rejected"
GROUP = "gsi"
SERVICES = ["dynamodb"]

_INDEX = "by-team-then-role"

_STAFF = [
    ("e1", "eng", "lead", "core"),
    ("e2", "eng", "lead", "infra"),
    ("e3", "eng", "dev", "core"),
    ("e4", "eng", "devops", "core"),
]


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone; only its not-found code means already gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(ctx, read, ok, *, cap_s: float = 120.0, every_s: float = 2.0):
    """Repeat ``read()`` until ``ok(value)``; raise with the last value when the bound is spent."""
    stop = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        left = ctx.time_left()
        if time.monotonic() >= stop or (left is not None and left <= every_s + 30):
            raise AssertionError(f"condition never held; last value {value!r}")
        time.sleep(every_s)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a GSI with a two-attribute sort key, begins_with counts as an inequality: on the first
    sort attribute followed by a condition on the second it is refused, while begins_with on the
    second after equality on the first returns exactly the matching items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.DesignPattern.MultiAttributeKeys.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-msk-prefix-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "emp", "AttributeType": "S"},
            {"AttributeName": "dept", "AttributeType": "S"},
            {"AttributeName": "title", "AttributeType": "S"},
            {"AttributeName": "squad", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "emp", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [
                {"AttributeName": "dept", "KeyType": "HASH"},
                {"AttributeName": "title", "KeyType": "RANGE"},
                {"AttributeName": "squad", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    for emp, dept, title, squad in _STAFF:
        ddb.put_item(TableName=table, Item={
            "emp": {"S": emp}, "dept": {"S": dept}, "title": {"S": title}, "squad": {"S": squad},
        })

    def query(expr: str, values: dict):
        return ddb.query(
            TableName=table, IndexName=_INDEX, KeyConditionExpression=expr,
            ExpressionAttributeValues={":d": {"S": "eng"}, **values},
        )["Items"]

    everyone = _until(ctx, lambda: query("dept = :d", {}), lambda found: len(found) == len(_STAFF))
    assert len(everyone) == len(_STAFF), f"the index held {everyone!r}"

    control = query("dept = :d AND title = :t AND begins_with(squad, :p)", {":t": {"S": "lead"}, ":p": {"S": "co"}})
    assert [h["emp"]["S"] for h in control] == ["e1"], (
        f"title = lead AND begins_with(squad, 'co') returned {control!r}, expected only e1"
    )

    code, message = _refusal(lambda: query(
        "dept = :d AND begins_with(title, :p) AND squad = :s", {":p": {"S": "dev"}, ":s": {"S": "core"}},
    ))
    expected = (
        "RANGE key attributes title must have equality conditions specified in the query "
        "because a condition is present on key attribute squad"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"begins_with on title followed by squad = core must be refused as "
        f"{('ValidationException', expected)!r}; got {(code, message)!r}"
    )

    prefix_only = query("dept = :d AND begins_with(title, :p)", {":p": {"S": "dev"}})
    assert sorted(h["emp"]["S"] for h in prefix_only) == ["e3", "e4"], (
        f"begins_with(title, 'dev') alone returned {prefix_only!r}, expected e3 and e4"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
