"""ddb-gsi-index-arns-and-throughput-are-derived-per-index."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-index-arns-and-throughput-are-derived-per-index"
GROUP = "representation"
SERVICES = ["dynamodb"]

#: The six indexes the table declares, in declaration order: (name, hash key, range key or None).
_INDEXES = (
    ("TaskStatus_CreationTime", ("TaskStatus", "S"), ("CreationTime", "N")),
    ("TaskId", ("TaskId", "S"), None),
    ("CreationTime", ("CreationTime", "N"), None),
    ("ContentIdOnly", ("ContentId", "S"), None),
    ("AssignedTo_TaskStatus", ("AssignedTo", "S"), ("TaskStatus", "S")),
    ("Priority_CreationTime", ("Priority", "S"), ("CreationTime", "N")),
)

#: Every attribute that appears in a key schema, and only those: the six a create must declare.
_ATTRS = (("ContentId", "S"), ("TaskId", "S"), ("TaskStatus", "S"), ("CreationTime", "N"),
          ("AssignedTo", "S"), ("Priority", "S"))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every index gets its OWN derived ARN and its own zeroed throughput, size and item count.

    Six indexes on one table must keep six distinct ARNs, each derived as
    <table ARN>/index/<name>, rather than one shared ARN or a copied throughput block.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_GlobalSecondaryIndexDescription.html
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-arn-")

    desc = ddb.describe_table(TableName=name)["Table"]
    gsis = desc.get("GlobalSecondaryIndexes") or []
    assert len(gsis) == len(_INDEXES), (
        f"expected {len(_INDEXES)} indexes, got {len(gsis)}"
    )
    arns = {g["IndexName"]: g["IndexArn"] for g in gsis}
    want = {i: desc["TableArn"] + "/index/" + i for i, _h, _r in _INDEXES}
    assert arns == want, (
        f"the index ARNs are {arns!r}, expected each derived from the table ARN as {want!r}"
    )
    assert len(set(arns.values())) == len(_INDEXES), (
        f"the six indexes share ARNs: {sorted(arns.values())!r}"
    )
    for gsi in gsis:
        throughput = gsi["ProvisionedThroughput"]
        assert (throughput["ReadCapacityUnits"], throughput["WriteCapacityUnits"]) == (0, 0), (
            f"index {gsi['IndexName']!r} on an on-demand table reports throughput {throughput!r}, "
            f"expected both capacity units 0"
        )
        assert (gsi["ItemCount"], gsi["IndexSizeBytes"]) == (0, 0), (
            f"index {gsi['IndexName']!r} on a table with no writes reports "
            f"{(gsi['ItemCount'], gsi['IndexSizeBytes'])!r}, expected (0, 0)"
        )


# ===== helpers =====

def _index_defs() -> list:
    defs = []
    for index, hash_key, range_key in _INDEXES:
        schema = [{"AttributeName": hash_key[0], "KeyType": "HASH"}]
        if range_key is not None:
            schema.append({"AttributeName": range_key[0], "KeyType": "RANGE"})
        defs.append({"IndexName": index, "KeySchema": schema,
                     "Projection": {"ProjectionType": "ALL"}})
    return defs


def _create_table(ctx, prefix: str) -> str:
    """The carved six-index table, waited to ACTIVE. Cleanup registered before anything else runs."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "ContentId", "KeyType": "HASH"},
                   {"AttributeName": "TaskId", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": t} for n, t in _ATTRS],
        BillingMode="PAY_PER_REQUEST",
        GlobalSecondaryIndexes=_index_defs(),
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
