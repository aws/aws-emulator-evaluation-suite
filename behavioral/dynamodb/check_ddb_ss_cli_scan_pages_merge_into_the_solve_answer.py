"""ddb-ss-cli-scan-pages-merge-into-the-solve-answer."""
from __future__ import annotations

import json
import subprocess

from fidelity_tests_runner import require_tools
from behavioral_harness import tags

CHECK = "ddb-ss-cli-scan-pages-merge-into-the-solve-answer"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: Five seeded records: (id, timestamp, status, category, score, name, email). Every expected set
#: is derived from these at run time.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`aws dynamodb scan --page-size 2` merges Count across pages to 5 in JSON output, prints per-page
    counts [2, 2, 1] for a text --query, and lists all five records' statuses.
    """
    require_tools("aws")
    name = _seed(ctx, "cli")
    base = ["aws", "dynamodb", "scan", "--region", ctx.region, "--table-name", name,
            "--consistent-read", "--page-size", "2"]

    def cli(*extra):
        proc = subprocess.run(base + list(extra), env=ctx.subprocess_env(), capture_output=True,
                              text=True, timeout=120)
        assert proc.returncode == 0, (
            f"`aws dynamodb scan {' '.join(extra)}` exited {proc.returncode}: {proc.stderr[-400:]!r}"
        )
        return proc.stdout

    merged = json.loads(cli("--select", "COUNT", "--output", "json"))
    assert (merged["Count"], merged["ScannedCount"]) == (len(_ROWS), len(_ROWS)), (
        f"the CLI's merged COUNT is {merged!r}, expected Count and ScannedCount {len(_ROWS)}"
    )
    per_page = [int(x) for x in cli("--select", "COUNT", "--query", "Count", "--output", "text").split()]
    assert per_page == [2, 2, 1], (
        f"the per-page counts of a 2-item-page scan are {per_page!r}, expected [2, 2, 1] -- "
        f"Limit=2 must cut 5 items into three pages"
    )
    statuses = cli("--projection-expression", "#s", "--expression-attribute-names",
                   '{"#s":"status"}', "--query", "Items[].status.S", "--output", "text").split()
    assert sorted(statuses) == sorted(r[2] for r in _ROWS), (
        f"the CLI listed statuses {sorted(statuses)!r}, expected {sorted(r[2] for r in _ROWS)!r}"
    )


def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str) -> str:
    """Create an id/timestamp-keyed table and seed _ROWS with one BatchWriteItem."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbss-{short}-")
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
    resp = ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": _item(r)}} for r in _ROWS]})
    assert resp["UnprocessedItems"] == {}, (
        f"seeding BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed"
    )
    return name


def _ids(items) -> list:
    return sorted(i["id"]["S"] for i in items)


def _scan_all(ddb, **kw) -> tuple:
    """Every page of a strongly consistent scan: (items, Count sum, ScannedCount sum, pages)."""
    items, count, scanned, pages, start = [], 0, 0, 0, None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(ConsistentRead=True, **kw, **extra)
        items.extend(page.get("Items", []))
        count += page["Count"]
        scanned += page["ScannedCount"]
        pages += 1
        start = page.get("LastEvaluatedKey")
        if not start:
            return items, count, scanned, pages


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
