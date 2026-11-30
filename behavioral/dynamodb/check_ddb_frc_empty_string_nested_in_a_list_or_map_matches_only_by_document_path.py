"""ddb-frc-empty-string-nested-in-a-list-or-map-matches-only-by-document-path."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-empty-string-nested-in-a-list-or-map-matches-only-by-document-path"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: Records whose tag is a container holding an empty string, each with a positive ResolvedAt.
_NESTED = (
    {"id": {"S": "list"}, "tag": {"L": [{"S": ""}, {"S": "x"}]}, "ResolvedAt": {"N": "5"}},
    {"id": {"S": "map"}, "tag": {"M": {"inner": {"S": ""}}}, "ResolvedAt": {"N": "5"}},
    {"id": {"S": "set"}, "tag": {"SS": [""]}, "ResolvedAt": {"N": "5"}},
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An empty string inside an L, M or SS tag never equals '', but tag[0], tag.inner and contains() reach it.

    Equality is type-strict, so the empty-tag count stays 2; a filter on a nested empty value must name its document path.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "nest")
    _seed(ctx, name)
    _seed(ctx, name, _NESTED)
    for item in _NESTED:
        got = ddb.get_item(TableName=name, Key={"id": item["id"]}, ConsistentRead=True)["Item"]
        assert got == item, f"GetItem {item['id']['S']!r} returned {got!r}, expected {item!r}"

    every = _SEED_ITEMS + _NESTED
    live = [i for i in every if int(i["ResolvedAt"]["N"]) > 0]

    def holds_empty(tag) -> bool:
        kind, value = next(iter(tag.items()))
        if kind == "S":
            return True  # every string contains the empty substring
        if kind == "SS":
            return "" in value
        if kind == "L":
            return {"S": ""} in value
        return False

    want = {
        "equality": _MATCH,
        "list-element": tuple(sorted(i["id"]["S"] for i in live
                                     if "L" in i["tag"] and i["tag"]["L"][0] == {"S": ""})),
        "map-member": tuple(sorted(i["id"]["S"] for i in live
                                   if "M" in i["tag"] and i["tag"]["M"].get("inner") == {"S": ""})),
        "contains": tuple(sorted(i["id"]["S"] for i in live if holds_empty(i["tag"]))),
    }
    names = {"#t": "tag", "#i": "inner"}
    filters = {
        "equality": ("#t = :empty_tag AND ResolvedAt > :zero", {"#t": "tag"}),
        "list-element": ("#t[0] = :empty_tag AND ResolvedAt > :zero", {"#t": "tag"}),
        "map-member": ("#t.#i = :empty_tag AND ResolvedAt > :zero", names),
        "contains": ("contains(#t, :empty_tag) AND ResolvedAt > :zero", {"#t": "tag"}),
    }
    got = {}
    for label, (expr, attr_names) in filters.items():
        res = _scan(ddb, name, FilterExpression=expr, ExpressionAttributeNames=attr_names,
                    ExpressionAttributeValues=_VALUES)
        got[label] = _ids(res["items"])
        assert res["scanned"] == len(every), (
            f"the {label} filter examined {res['scanned']!r} items, expected {len(every)}"
        )
    assert got == want, f"the filters selected {got!r}, expected {want!r}"


# Seed: two items with an EMPTY `tag` string and a positive `ResolvedAt`, one tagged `active`
# with `ResolvedAt` 0. Every expected count is derived from these items.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The filter under test: empty tag and a positive ResolvedAt.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed: the ids the filter selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """Create an on-demand table with an `id` (S) hash key, optionally a GSI on tag."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbfrc-{label}-")
    extra = {}
    attrs = [{"AttributeName": "id", "AttributeType": "S"}]
    if gsi_on_tag:
        attrs.append({"AttributeName": "tag", "AttributeType": "S"})
        extra["GlobalSecondaryIndexes"] = [{
            "IndexName": "by-tag", "KeySchema": [{"AttributeName": "tag", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"}}]
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=attrs,
        BillingMode="PAY_PER_REQUEST",
        **extra,
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _seed(ctx, name: str, items=_SEED_ITEMS) -> None:
    """Write the items in one BatchWriteItem."""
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
        out["pages"].append((page["Count"], page["ScannedCount"], "Items" in page))
        start = page.get("LastEvaluatedKey")
        if not start:
            return out


def _ids(items) -> tuple:
    return tuple(sorted(i["id"]["S"] for i in items))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
