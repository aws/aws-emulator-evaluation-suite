"""create-table-gsi-include-over-twenty-non-key-attributes-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-table-gsi-include-over-twenty-non-key-attributes-rejected'
GROUP = 'indexes'
SERVICES = ['dynamodb']

_PROJECTED = [f"p{i:02d}" for i in range(20)]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateTable was accepted but must be refused: {out['TableDescription']['TableStatus']!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _create(ddb, name: str, non_key: list[str]) -> dict:
    return ddb.create_table(
        TableName=name,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "gk", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": "by-gk",
            "KeySchema": [{"AttributeName": "gk", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": non_key},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


def _active(ddb, name: str) -> dict:
    deadline = time.monotonic() + 600
    while True:
        desc = ddb.describe_table(TableName=name)["Table"]
        states = [desc["TableStatus"]] + [g["IndexStatus"] for g in desc.get("GlobalSecondaryIndexes", [])]
        if all(s == "ACTIVE" for s in states):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"table and index still {states!r} after 600 s")
        time.sleep(5)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A GSI INCLUDE projection of 20 non-key attributes is created and its index serves exactly
    those attributes; a list of 21 refuses CreateTable and leaves no table behind.
    """
    ddb = ctx.client("dynamodb")
    good = ctx.unique_name("sim2real-ddb-inc20-")
    _create(ddb, good, _PROJECTED)
    ctx.on_cleanup(lambda t=good: _drop_table(ddb, t))
    desc = _active(ddb, good)
    proj = desc["GlobalSecondaryIndexes"][0]["Projection"]
    assert proj["ProjectionType"] == "INCLUDE" and sorted(proj["NonKeyAttributes"]) == _PROJECTED, (
        f"the index projection reads back as {proj!r}"
    )

    item = {"pk": {"S": "row"}, "gk": {"S": "g"}, "extra": {"S": "not projected"}}
    item.update({n: {"S": f"value-{n}"} for n in _PROJECTED})
    ddb.put_item(TableName=good, Item=item)
    deadline = time.monotonic() + 60
    while True:
        rows = ddb.query(
            TableName=good, IndexName="by-gk", KeyConditionExpression="gk = :g",
            ExpressionAttributeValues={":g": {"S": "g"}},
        )["Items"]
        if rows:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the item never appeared in the index within 60 s")
        time.sleep(2)
    assert len(rows) == 1, f"the index returned {len(rows)} items for one write"
    assert sorted(rows[0]) == sorted(["pk", "gk", *_PROJECTED]), (
        f"the index served attributes {sorted(rows[0])!r}; expected the keys and the 20 projected ones"
    )

    bad = ctx.unique_name("sim2real-ddb-inc21-")
    over = _PROJECTED + ["p20"]
    try:
        accepted = _create(ddb, bad, over)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda t=bad: _drop_table(ddb, t))
        raise AssertionError(
            f"CreateTable with 21 non-key attributes was accepted: {accepted['TableDescription']['TableStatus']!r}"
        )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(over)}]' at "
        "'globalSecondaryIndexes.1.member.projection.nonKeyAttributes' failed to satisfy constraint: "
        "Member must have length less than or equal to 20",
    )
    assert got == want, f"21 non-key attributes gave {got!r}, expected {want!r}"
    missing = _refusal(lambda: ddb.describe_table(TableName=bad))
    assert missing == ("ResourceNotFoundException", f"Requested resource not found: Table: {bad} not found"), (
        f"the refused table is visible: {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
