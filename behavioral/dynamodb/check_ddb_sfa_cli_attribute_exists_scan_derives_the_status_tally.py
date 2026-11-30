"""ddb-sfa-cli-attribute-exists-scan-derives-the-status-tally."""
from __future__ import annotations

import json
import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ddb-sfa-cli-attribute-exists-scan-derives-the-status-tally"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`aws dynamodb scan --filter-expression attribute_exists(#a)` returns the three seeded items
    carrying the attribute, byte-identical to the seed, tallying 2 active and 1 inactive.
    """
    require_tools("aws")
    name = _make_table(ctx, "cli")
    _seed(ctx, name)

    # --consistent-read: a read straight after seeding must not come back short.
    argv = ["aws", "dynamodb", "scan", "--region", ctx.region, "--table-name", name,
            "--filter-expression", "attribute_exists(#a)",
            "--expression-attribute-names", json.dumps({"#a": _ATTR}),
            "--consistent-read", "--query", "Items", "--output", "json"]
    proc = subprocess.run(argv, env=ctx.subprocess_env(), capture_output=True, text=True,
                          timeout=120)
    assert proc.returncode == 0, f"`aws dynamodb scan` exited {proc.returncode}: {proc.stderr[-400:]!r}"
    items = json.loads(proc.stdout)
    assert _ids(items) == _WITH, f"the CLI scan returned {_ids(items)!r}, expected {_WITH!r}"
    active = sum(1 for i in items if i[_ATTR].get("S") == "active")
    inactive = sum(1 for i in items if i[_ATTR].get("S") == "inactive")
    assert (len(items), active, inactive) == (3, 2, 1), (
        f"the CLI scan tallies total={len(items)!r} active={active!r} inactive={inactive!r}, "
        f"expected 3 / 2 / 1"
    )
    by_id = {i["id"]["S"]: i for i in _SEED_ITEMS}
    differ = [i["id"]["S"] for i in items if i != by_id[i["id"]["S"]]]
    assert differ == [], f"the CLI returned items {differ!r} whose bytes differ from the seed"


# Six items under an `id` (S) + `timestamp` (N) key; exactly three carry the sparse `status`
# attribute. Every expected count is derived from these items.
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

#: A DynamoDB reserved word, which is why every expression aliases it.
_ATTR = "status"

#: The ids that carry the attribute and the ids that do not, derived from the seed.
_WITH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i))
_WITHOUT = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR not in i))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str) -> str:
    """An on-demand table keyed id (S) HASH + timestamp (N) RANGE."""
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

    Count and ScannedCount are per page; an eventually consistent read right after seeding may be short.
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
