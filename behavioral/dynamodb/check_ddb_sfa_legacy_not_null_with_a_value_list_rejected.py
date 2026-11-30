"""ddb-sfa-legacy-not-null-with-a-value-list-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-legacy-not-null-with-a-value-list-rejected"
GROUP = "filter-expression-validation"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ScanFilter NOT_NULL supplied with an AttributeValueList is refused ValidationException.

    NOT_NULL takes zero operands; an emulator that ignores the surplus list serves the exists
    answer to a malformed request.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "neg")
    _seed(ctx, name)

    # Positive control: the correctly formed request over the same table answers.
    good = _scan(ddb, name, FilterExpression="attribute_exists(#a)",
                 ExpressionAttributeNames={"#a": _ATTR})
    assert _ids(good["items"]) == _WITH, (
        f"the control attribute_exists scan returned {_ids(good['items'])!r}, expected {_WITH!r}"
    )

    # Break exactly one thing.
    code, msg = _error(lambda: ddb.scan(TableName=name, ConsistentRead=True,
                                        ScanFilter={_ATTR: {"ComparisonOperator": "NOT_NULL",
                                                            "AttributeValueList": [{"S": "active"}]}}))
    assert code == "ValidationException", (
        f"the malformed scan was refused with {code!r}, expected ValidationException"
    )
    expected = (
        "One or more parameter values were invalid: "
        "Invalid number of argument(s) for the NOT_NULL ComparisonOperator"
    )
    assert msg == expected, f"expected message {expected!r}, got {msg!r}"
    # A rejected read changes nothing: the table still answers the control exactly as before.
    again = _scan(ddb, name, FilterExpression="attribute_exists(#a)",
                  ExpressionAttributeNames={"#a": _ATTR})
    assert _ids(again["items"]) == _WITH and again["scanned"] == len(_ALL), (
        f"after the rejection the control scan returned {_ids(again['items'])!r} over "
        f"{again['scanned']!r} examined items, expected {_WITH!r} over {len(_ALL)}"
    )


# ===== inlined estate: seed =====
# What the carved-away `AwsCustomResource PopulateItems` (a single BatchWriteItem) would have written.
# VERBATIM the stack's `items` array: six
# items under an `id` (S) + `timestamp` (N) key, of which exactly three carry the sparse `status`
# attribute the task filters on. Every count below is derived from these bytes, so a re-typed copy
# would silently weaken the assertions.
_SEED_ITEMS = (
    {"id": {"S": "user-001"}, "timestamp": {"N": "1700000000"}, "status": {"S": "active"},
     "category": {"S": "premium"}, "score": {"N": "95"}, "name": {"S": "John Doe"},
     "email": {"S": "john@example.com"}},
    {"id": {"S": "user-002"}, "timestamp": {"N": "1700000001"}, "status": {"S": "inactive"},
     "category": {"S": "basic"}, "score": {"N": "67"}, "name": {"S": "Jane Smith"},
     "email": {"S": "jane@example.com"}},
    {"id": {"S": "user-003"}, "timestamp": {"N": "1700000002"}, "status": {"S": "active"},
     "category": {"S": "premium"}, "score": {"N": "88"}, "name": {"S": "Bob Wilson"},
     "email": {"S": "bob@example.com"}},
    {"id": {"S": "website-001"}, "timestamp": {"N": "1700000003"}, "category": {"S": "websites"},
     "score": {"N": "70"}, "name": {"S": "website1.com"}},
    {"id": {"S": "website-002"}, "timestamp": {"N": "1700000004"}, "category": {"S": "websites"},
     "score": {"N": "50"}, "name": {"S": "website2.com"}},
    {"id": {"S": "website-003"}, "timestamp": {"N": "1700000005"}, "category": {"S": "websites"},
     "score": {"N": "72"}, "name": {"S": "website3.com"}},
)

#: The attribute every filter below tests. A DynamoDB reserved word, which is
#: why every expression below aliases it.
_ATTR = "status"

#: Derived from the seed, never typed: the ids that carry the attribute and the ids that do not.
_WITH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i))
_WITHOUT = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR not in i))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str) -> str:
    """The table under a minted name: id (S) HASH + timestamp (N) RANGE, on demand."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbsfa-{label}-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _seed(ctx, name: str, items=_SEED_ITEMS) -> None:
    """Seeds the table with ONE BatchWriteItem."""
    resp = ctx.client("dynamodb").batch_write_item(
        RequestItems={name: [{"PutRequest": {"Item": item}} for item in items]})
    assert resp["UnprocessedItems"] == {}, (
        f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
    )


def _scan(ddb, name: str, **kwargs) -> dict:
    """Every page of a strongly consistent Scan: the items plus the summed Count and ScannedCount.

    Paginated, because Count and ScannedCount are PER PAGE; strongly consistent, because an
    eventually consistent read straight after the seeding may legitimately come back short.
    """
    out = {"items": [], "count": 0, "scanned": 0, "pages": []}
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(TableName=name, ConsistentRead=True, **kwargs, **extra)
        out["items"].extend(page.get("Items", []))
        out["count"] += page["Count"]
        out["scanned"] += page["ScannedCount"]
        out["pages"].append((page["Count"], page["ScannedCount"]))
        start = page.get("LastEvaluatedKey")
        if not start:
            return out


def _ids(items) -> tuple:
    return tuple(sorted(i["id"]["S"] for i in items))


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
