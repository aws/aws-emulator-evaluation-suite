"""ddb-gsi-table-defaults-applied-and-undeclared-blocks-absent."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-table-defaults-applied-and-undeclared-blocks-absent"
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
    """The documented WarmThroughput default applies to the table and, independently, to each of
    six indexes; an index's undeclared OnDemandThroughput cap stays absent though every index
    already carries its own throughput and size.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_WarmThroughput.html
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-dflt-")

    desc = ddb.describe_table(TableName=name)["Table"]
    warm = {"ReadUnitsPerSecond": 12000, "WriteUnitsPerSecond": 4000, "Status": "ACTIVE"}
    assert desc.get("WarmThroughput") == warm, (
        f"the table's WarmThroughput is {desc.get('WarmThroughput')!r}, expected the default {warm!r}"
    )
    gsis = {g["IndexName"]: g for g in (desc.get("GlobalSecondaryIndexes") or [])}
    want_names = {i for i, _h, _r in _INDEXES}
    assert set(gsis) == want_names, (
        f"the table reports indexes {sorted(gsis)!r}, expected exactly {sorted(want_names)!r}"
    )
    bad_warm = {n: g.get("WarmThroughput") for n, g in gsis.items() if g.get("WarmThroughput") != warm}
    assert not bad_warm, (
        f"the default is not applied independently to every index -- {bad_warm!r} diverge from "
        f"the table-wide default {warm!r}"
    )
    invented = sorted(n for n, g in gsis.items() if "OnDemandThroughput" in g)
    assert not invented, (
        f"index(es) {invented!r} carry an undeclared OnDemandThroughput block though nobody "
        f"requested a per-index cap: {[gsis[n].get('OnDemandThroughput') for n in invented]!r}"
    )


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
