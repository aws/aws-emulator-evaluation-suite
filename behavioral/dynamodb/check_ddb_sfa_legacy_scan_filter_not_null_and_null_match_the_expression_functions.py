"""ddb-sfa-legacy-scan-filter-not-null-and-null-match-the-expression-functions."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-legacy-scan-filter-not-null-and-null-match-the-expression-functions"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c2", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Legacy ScanFilter NOT_NULL and NULL match attribute_exists and attribute_not_exists.

    NE counts a missing attribute as not equal to the probe; NOT_CONTAINS and a Binary-typed
    comparison instead need the attribute present. A wrong AttributeValueList size is rejected.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "legacy")
    _seed(ctx, name)
    names = {"#a": _ATTR}

    not_null = _ids(_scan(ddb, name, ScanFilter={_ATTR: {"ComparisonOperator": "NOT_NULL"}})["items"])
    null = _ids(_scan(ddb, name, ScanFilter={_ATTR: {"ComparisonOperator": "NULL"}})["items"])
    have = _ids(_scan(ddb, name, FilterExpression="attribute_exists(#a)",
                      ExpressionAttributeNames=names)["items"])
    lack = _ids(_scan(ddb, name, FilterExpression="attribute_not_exists(#a)",
                      ExpressionAttributeNames=names)["items"])
    assert not_null == have == _WITH, (
        f"ScanFilter NOT_NULL returned {not_null!r} and attribute_exists {have!r}; both must be "
        f"{_WITH!r}"
    )
    assert null == lack == _WITHOUT, (
        f"ScanFilter NULL returned {null!r} and attribute_not_exists {lack!r}; both must be "
        f"{_WITHOUT!r}"
    )

    ne = _ids(_scan(ddb, name, ScanFilter={_ATTR: {"ComparisonOperator": "NE",
                                                    "AttributeValueList": [{"S": _NE_PROBE}]}})["items"])
    ne_expr = _ids(_scan(ddb, name, FilterExpression="NOT (#a = :v)",
                        ExpressionAttributeNames=names,
                        ExpressionAttributeValues={":v": {"S": _NE_PROBE}})["items"])
    assert ne == ne_expr == _EXPECT_NE, (
        f"ScanFilter NE returned {ne!r} and the negated-equality expression {ne_expr!r}; both "
        f"must be {_EXPECT_NE!r}, counting an item missing {_ATTR!r} as not equal"
    )

    not_contains = _ids(_scan(ddb, name, ScanFilter={
        _ATTR: {"ComparisonOperator": "NOT_CONTAINS", "AttributeValueList": [{"S": _CONTAINS_PROBE}]}
    })["items"])
    not_contains_expr = _ids(_scan(ddb, name, FilterExpression="attribute_exists(#a) AND NOT contains(#a, :v)",
                                   ExpressionAttributeNames=names,
                                   ExpressionAttributeValues={":v": {"S": _CONTAINS_PROBE}})["items"])
    assert not_contains == not_contains_expr == _EXPECT_NOT_CONTAINS, (
        f"ScanFilter NOT_CONTAINS returned {not_contains!r} and the exists-plus-negated-contains "
        f"expression {not_contains_expr!r}; both must be {_EXPECT_NOT_CONTAINS!r}, excluding "
        f"every item missing {_ATTR!r}, unlike NE"
    )

    tok_names = {"#t": _TOKEN_ATTR}
    eq = _ids(_scan(ddb, name, ScanFilter={_TOKEN_ATTR: {"ComparisonOperator": "EQ",
                                                         "AttributeValueList": [{"B": _EQ_PROBE}]}})["items"])
    eq_expr = _ids(_scan(ddb, name, FilterExpression="#t = :v", ExpressionAttributeNames=tok_names,
                        ExpressionAttributeValues={":v": {"B": _EQ_PROBE}})["items"])
    assert eq == eq_expr == _EXPECT_EQ, (
        f"ScanFilter EQ on a Binary attribute returned {eq!r} and the equality expression "
        f"{eq_expr!r}; both must be {_EXPECT_EQ!r}"
    )

    gt = _ids(_scan(ddb, name, ScanFilter={_TOKEN_ATTR: {"ComparisonOperator": "GT",
                                                         "AttributeValueList": [{"B": _GT_PROBE}]}})["items"])
    gt_expr = _ids(_scan(ddb, name, FilterExpression="#t > :v", ExpressionAttributeNames=tok_names,
                        ExpressionAttributeValues={":v": {"B": _GT_PROBE}})["items"])
    assert gt == gt_expr == _EXPECT_GT, (
        f"ScanFilter GT on a Binary attribute returned {gt!r} and the greater-than expression "
        f"{gt_expr!r}; both must be {_EXPECT_GT!r}, ordering bytes as unsigned"
    )

    # Break exactly one thing: NE takes exactly one AttributeValueList element, never two.
    bad_code, bad_msg = _error(lambda: ddb.scan(
        TableName=name, ConsistentRead=True,
        ScanFilter={_ATTR: {"ComparisonOperator": "NE",
                            "AttributeValueList": [{"S": _NE_PROBE}, {"S": _NE_PROBE}]}}))
    assert bad_code == "ValidationException", (
        f"NE with two AttributeValueList elements was rejected with {bad_code!r}, expected "
        f"ValidationException"
    )
    assert bad_msg == _BAD_ARITY_MESSAGE, f"expected message {_BAD_ARITY_MESSAGE!r}, got {bad_msg!r}"
    # The rejected request changes nothing: the well-formed NE scan still answers as before.
    ne_again = _ids(_scan(ddb, name, ScanFilter={_ATTR: {"ComparisonOperator": "NE",
                                                          "AttributeValueList": [{"S": _NE_PROBE}]}})["items"])
    assert ne_again == _EXPECT_NE, (
        f"after the rejected malformed NE, the well-formed NE returned {ne_again!r}, expected "
        f"{_EXPECT_NE!r} unchanged"
    )


# Six items under an `id` (S) + `timestamp` (N) key; exactly three carry the sparse `status`
# string attribute and `token` binary attribute. Every expected count is derived from these items.
_SEED_ITEMS = (
    {"id": {"S": "user-001"}, "timestamp": {"N": "1700000000"}, "status": {"S": "active"},
     "token": {"B": b"\x01"}, "category": {"S": "premium"}, "score": {"N": "95"},
     "name": {"S": "John Doe"}, "email": {"S": "john@example.com"}},
    {"id": {"S": "user-002"}, "timestamp": {"N": "1700000001"}, "status": {"S": "inactive"},
     "token": {"B": b"\x02"}, "category": {"S": "basic"}, "score": {"N": "67"},
     "name": {"S": "Jane Smith"}, "email": {"S": "jane@example.com"}},
    {"id": {"S": "user-003"}, "timestamp": {"N": "1700000002"}, "status": {"S": "active"},
     "token": {"B": b"\x03"}, "category": {"S": "premium"}, "score": {"N": "88"},
     "name": {"S": "Bob Wilson"}, "email": {"S": "bob@example.com"}},
    {"id": {"S": "website-001"}, "timestamp": {"N": "1700000003"}, "category": {"S": "websites"},
     "score": {"N": "70"}, "name": {"S": "website1.com"}},
    {"id": {"S": "website-002"}, "timestamp": {"N": "1700000004"}, "category": {"S": "websites"},
     "score": {"N": "50"}, "name": {"S": "website2.com"}},
    {"id": {"S": "website-003"}, "timestamp": {"N": "1700000005"}, "category": {"S": "websites"},
     "score": {"N": "72"}, "name": {"S": "website3.com"}},
)

#: The sparse string attribute. A DynamoDB reserved word, which is why every expression aliases it.
_ATTR = "status"

#: The sparse Binary attribute, carried by the same items that carry `_ATTR`.
_TOKEN_ATTR = "token"

#: Derived from the seed, never typed: the ids that carry the attribute and the ids that do not.
_WITH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i))
_WITHOUT = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR not in i))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))

#: NE counts an item lacking `_ATTR` as not equal to the probe, same as one whose value differs.
_NE_PROBE = "active"
_EXPECT_NE = tuple(sorted(
    i["id"]["S"] for i in _SEED_ITEMS if i.get(_ATTR, {}).get("S") != _NE_PROBE
))

#: Unlike NE, NOT_CONTAINS excludes an item lacking `_ATTR` rather than counting it a match.
_CONTAINS_PROBE = "in"
_EXPECT_NOT_CONTAINS = tuple(sorted(
    i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i and _CONTAINS_PROBE not in i[_ATTR]["S"]
))

#: EQ and GT on the Binary attribute, derived from the raw bytes rather than typed.
_EQ_PROBE = b"\x02"
_EXPECT_EQ = tuple(sorted(
    i["id"]["S"] for i in _SEED_ITEMS if i.get(_TOKEN_ATTR, {}).get("B") == _EQ_PROBE
))
_GT_PROBE = b"\x01"
_EXPECT_GT = tuple(sorted(
    i["id"]["S"] for i in _SEED_ITEMS if i.get(_TOKEN_ATTR, {}).get("B", b"") > _GT_PROBE
))

#: Every legacy comparison operator but BETWEEN and IN takes exactly one AttributeValueList
#: element; AWS names the operator in the message, so NE's wrong-arity message is fixed here.
_BAD_ARITY_MESSAGE = (
    "One or more parameter values were invalid: Invalid number of argument(s) for the NE "
    "ComparisonOperator"
)


def _make_table(ctx, label: str) -> str:
    """An on-demand table keyed by id (S) HASH + timestamp (N) RANGE."""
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
    """Write the seed items in one BatchWriteItem."""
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
