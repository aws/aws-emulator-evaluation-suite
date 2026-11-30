"""ddb-frc-cli-select-count-query-prints-the-count."""
from __future__ import annotations

import json
import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ddb-frc-cli-select-count-query-prints-the-count"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The CLI's own JSON-blob filter and JMESPath --query agree with the SDK on a Select=COUNT scan.

    The CLI parses `--expression-attribute-values` itself and applies `--query` client-side, so its
    Count, ScannedCount and the absence of an Items key must match the SDK's structured response.
    """
    require_tools("aws")
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "cli")
    _seed(ctx, name)
    argv = ["aws", "dynamodb", "scan", "--table-name", name, "--region", ctx.region,
            "--filter-expression", _FILTER,
            "--expression-attribute-values", json.dumps(_VALUES),
            "--select", "COUNT", "--consistent-read"]
    proc = subprocess.run(argv + ["--output", "json"], env=ctx.subprocess_env(),
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"`aws dynamodb scan` exited {proc.returncode}: {proc.stderr[-400:]!r}"
    cli = json.loads(proc.stdout)
    sdk = _scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES, Select="COUNT")
    assert cli["Count"] == sdk["count"] == len(_MATCH), (
        f"the CLI's Count is {cli.get('Count')!r} and the SDK's is {sdk['count']!r}, expected {len(_MATCH)}"
    )
    assert cli["ScannedCount"] == sdk["scanned"] == len(_SEED_ITEMS), (
        f"the CLI's ScannedCount is {cli.get('ScannedCount')!r} and the SDK's is {sdk['scanned']!r}, "
        f"expected {len(_SEED_ITEMS)}"
    )
    assert "Items" not in cli, f"the CLI's own JSON for a Select=COUNT scan carried Items: {cli!r}"

    text_proc = subprocess.run(argv + ["--query", "Count", "--output", "text"],
                               env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert text_proc.returncode == 0, (
        f"`aws dynamodb scan --query Count` exited {text_proc.returncode}: {text_proc.stderr[-400:]!r}"
    )
    assert text_proc.stdout.strip() == str(len(_MATCH)), (
        f"the CLI's --query Count --output text printed {text_proc.stdout.strip()!r}, expected "
        f"{str(len(_MATCH))!r}"
    )


# Three items under an `id` (S) hash key: two with an EMPTY `tag` string and a positive
# `ResolvedAt`, one tagged `active` with `ResolvedAt` 0.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed, never typed: the ids the filter selects.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """A table under a minted name: id (S) HASH, on demand capacity."""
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
    """One BatchWriteItem writing the seed items."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
