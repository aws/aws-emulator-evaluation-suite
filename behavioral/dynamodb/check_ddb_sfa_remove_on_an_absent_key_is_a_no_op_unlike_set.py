"""ddb-sfa-remove-on-an-absent-key-is-a-no-op-unlike-set."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-remove-on-an-absent-key-is-a-no-op-unlike-set"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem REMOVE of an attribute a key never had, on a key that holds no item, is a true no-op: it creates nothing.

    Only a write that actually changes an attribute -- a SET -- upserts the key-only item, which then joins attribute_exists, never attribute_not_exists.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "ghost")
    _seed(ctx, name)
    names = {"#a": _ATTR}
    ghost = {"id": {"S": "user-004"}, "timestamp": {"N": "1700000006"}}
    written = {"id": {"S": "user-005"}, "timestamp": {"N": "1700000007"}}
    for key in (ghost, written):
        pre = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)
        assert "Item" not in pre, f"the seed already holds {key!r}: {pre.get('Item')!r}"

    resp = ddb.update_item(TableName=name, Key=ghost, UpdateExpression="REMOVE #a",
                           ExpressionAttributeNames=names, ReturnValues="ALL_NEW")
    assert "Attributes" not in resp, (
        f"REMOVE of an absent attribute on an absent key returned ALL_NEW {resp.get('Attributes')!r}, "
        f"expected no item to have been created"
    )
    after_remove = ddb.get_item(TableName=name, Key=ghost, ConsistentRead=True)
    assert "Item" not in after_remove, (
        f"the no-op REMOVE created {after_remove.get('Item')!r}: removing an attribute that was "
        f"never there must not upsert the key"
    )

    want_written = {**written, _ATTR: {"S": "ghost"}}
    resp2 = ddb.update_item(TableName=name, Key=written, UpdateExpression="SET #a = :v",
                            ConditionExpression="attribute_not_exists(#k)",
                            ExpressionAttributeNames={**names, "#k": "id"},
                            ExpressionAttributeValues={":v": {"S": "ghost"}}, ReturnValues="ALL_NEW")
    assert resp2.get("Attributes") == want_written, (
        f"a guarded SET on an absent key returned ALL_NEW {resp2.get('Attributes')!r}, "
        f"expected the upserted item {want_written!r}"
    )
    stored_written = ddb.get_item(TableName=name, Key=written, ConsistentRead=True).get("Item")
    assert stored_written == want_written, (
        f"GetItem after the guarded SET returned {stored_written!r}, expected {want_written!r}"
    )

    have = _scan(ddb, name, FilterExpression="attribute_exists(#a)", ExpressionAttributeNames=names)
    lack = _scan(ddb, name, FilterExpression="attribute_not_exists(#a)", ExpressionAttributeNames=names)
    want_have = tuple(sorted(_WITH + ("user-005",)))
    assert (_ids(have["items"]), have["scanned"]) == (want_have, len(_ALL) + 1), (
        f"attribute_exists returned {_ids(have['items'])!r} over {have['scanned']!r} examined "
        f"items, expected {want_have!r} over {len(_ALL) + 1}"
    )
    assert (_ids(lack["items"]), lack["scanned"]) == (_WITHOUT, len(_ALL) + 1), (
        f"attribute_not_exists returned {_ids(lack['items'])!r} over {lack['scanned']!r} examined "
        f"items, expected exactly {_WITHOUT!r}: the no-op REMOVE on {ghost!r} created nothing to join it"
    )


# ===== inlined estate: seed =====
#: Six items under an `id` (S) + `timestamp` (N) key, of which exactly three carry the sparse
#: `status` attribute. Every expected set below is derived from these items.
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

#: The sparse attribute. A DynamoDB reserved word, so every expression aliases it.
_ATTR = "status"

#: Derived from the seed: the ids that carry the attribute, the ids that do not, and all ids.
_WITH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i))
_WITHOUT = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR not in i))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str) -> str:
    """A tagged on-demand table keyed id (S) HASH + timestamp (N) RANGE, deleted at cleanup."""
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
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _seed(ctx, name: str, items=_SEED_ITEMS) -> None:
    """Write the seed in one BatchWriteItem."""
    resp = ctx.client("dynamodb").batch_write_item(
        RequestItems={name: [{"PutRequest": {"Item": item}} for item in items]})
    assert resp["UnprocessedItems"] == {}, (
        f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
    )


def _scan(ddb, name: str, **kwargs) -> dict:
    """Every page of a strongly consistent Scan: the items plus the summed Count and ScannedCount."""
    out = {"items": [], "count": 0, "scanned": 0}
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(TableName=name, ConsistentRead=True, **kwargs, **extra)
        out["items"].extend(page["Items"])
        out["count"] += page["Count"]
        out["scanned"] += page["ScannedCount"]
        start = page.get("LastEvaluatedKey")
        if not start:
            return out


def _ids(items) -> tuple:
    return tuple(sorted(i["id"]["S"] for i in items))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
