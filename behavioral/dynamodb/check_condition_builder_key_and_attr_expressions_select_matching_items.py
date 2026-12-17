"""condition-builder-key-and-attr-expressions-select-matching-items."""
from __future__ import annotations

from decimal import Decimal

from boto3.dynamodb.conditions import Attr, ConditionExpressionBuilder, Key
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "condition-builder-key-and-attr-expressions-select-matching-items"
GROUP = "sdk-conditions"
SERVICES = ["dynamodb"]

_ROWS = [
    # (sk, status, labels, colour, comment, title)
    (5, "open", {"urgent"}, "red", None, "Tune"),
    (10, "open", {"later"}, "red", None, "Trim"),
    (15, "closed", {"urgent", "later"}, "blue", None, "Tidy"),
    (20, "closed", {"later"}, "blue", None, "Tag"),
    (25, "open", {"later"}, "green", None, "Tilt"),
    (30, "open", {"later"}, "blue", "has a note", "Trace"),
    (35, "open", {"later"}, "blue", None, "Ta"),
    (40, "open", {"later"}, "red", None, "Undo"),
    (45, "pending", {"urgent"}, "red", None, "Test"),
    (50, "open", {"later"}, "red", None, "Toss"),
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _doc(partition: str, row: tuple) -> dict:
    sk, status, labels, colour, comment, title = row
    doc = {
        "pk": partition,
        "sk": Decimal(sk),
        "status": status,
        "labels": labels,
        "meta": {"colour": colour},
        "title": title,
    }
    if comment is not None:
        doc["comment"] = comment
    return doc


def _wanted(doc: dict) -> bool:
    """The same predicate as the expressions below, evaluated locally."""
    return (
        doc["pk"] == "alpha"
        and 10 <= doc["sk"] <= 45
        and (doc["status"] == "open" or "urgent" in doc["labels"])
        and doc["meta"]["colour"] in ("red", "blue")
        and "comment" not in doc
        and doc["title"].startswith("T")
        and len(doc["title"]) >= 3
    )


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Key and Attr conditions built by boto3, a nested path included, make a Query return
    exactly the items the same predicate selects, in sort-key order.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Query.FilterExpression.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-condb-")
    ddb.create_table(
        TableName=table,
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "N"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ser = TypeSerializer()
    docs = [_doc(part, row) for part in ("alpha", "beta") for row in _ROWS]
    for doc in docs:
        ddb.put_item(TableName=table, Item={k: ser.serialize(v) for k, v in doc.items()})

    key_cond = Key("pk").eq("alpha") & Key("sk").between(Decimal(10), Decimal(45))
    filt = (
        (Attr("status").eq("open") | Attr("labels").contains("urgent"))
        & Attr("meta.colour").is_in(["red", "blue"])
        & Attr("comment").not_exists()
        & Attr("title").begins_with("T")
        & Attr("title").size().gte(3)
    )
    builder = ConditionExpressionBuilder()
    built_key = builder.build_expression(key_cond, is_key_condition=True)
    built_filter = builder.build_expression(filt)
    names = {**built_key.attribute_name_placeholders, **built_filter.attribute_name_placeholders}
    values = {
        ph: ser.serialize(v)
        for ph, v in {
            **built_key.attribute_value_placeholders,
            **built_filter.attribute_value_placeholders,
        }.items()
    }

    deser = TypeDeserializer()
    returned = []
    scanned = 0
    pages = ddb.get_paginator("query").paginate(
        TableName=table,
        KeyConditionExpression=built_key.condition_expression,
        FilterExpression=built_filter.condition_expression,
        ExpressionAttributeNames=names,
        ExpressionAttributeValues=values,
        ConsistentRead=True,
    )
    for page in pages:
        scanned += page["ScannedCount"]
        returned.extend({k: deser.deserialize(v) for k, v in it.items()} for it in page["Items"])

    expected = sorted(int(d["sk"]) for d in docs if _wanted(d))
    got = [int(d["sk"]) for d in returned]
    assert got == expected, f"the query returned sort keys {got!r}, expected {expected!r} in order"
    assert all(d["pk"] == "alpha" for d in returned), (
        f"items from another partition were returned: {[d['pk'] for d in returned]!r}"
    )
    in_range = sum(1 for d in docs if d["pk"] == "alpha" and 10 <= d["sk"] <= 45)
    assert scanned == in_range, (
        f"ScannedCount totalled {scanned}, expected the {in_range} items the key condition reads"
    )
    by_sk = {int(d["sk"]): d for d in docs if d["pk"] == "alpha"}
    for item in returned:
        assert item == by_sk[int(item["sk"])], (
            f"a returned item differs from what was written: {item!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
