"""ddb-gsi-six-index-table-round-trip."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-six-index-table-round-trip"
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
    """All six declared indexes round-trip independently, each with its own key schema, ALL
    projection and ACTIVE status, mixed S and N sort keys and no others -- and AttributeDefinitions
    holds exactly the six key attributes, excluding the unindexed `Description`.
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-cfg-")

    desc = ddb.describe_table(TableName=name)["Table"]
    gsis = {g["IndexName"]: g for g in (desc.get("GlobalSecondaryIndexes") or [])}
    want_names = {i for i, _h, _r in _INDEXES}
    assert set(gsis) == want_names, (
        f"the table reports indexes {sorted(gsis)!r}, expected exactly {sorted(want_names)!r}"
    )
    for index, hash_key, range_key in _INDEXES:
        want_schema = [{"AttributeName": hash_key[0], "KeyType": "HASH"}]
        if range_key is not None:
            want_schema.append({"AttributeName": range_key[0], "KeyType": "RANGE"})
        assert gsis[index]["KeySchema"] == want_schema, (
            f"index {index!r} came back with key schema {gsis[index]['KeySchema']!r}, expected "
            f"{want_schema!r} -- HASH first, and a hash-only index must not acquire a RANGE key"
        )
        assert gsis[index]["Projection"] == {"ProjectionType": "ALL"}, (
            f"index {index!r} reports projection {gsis[index]['Projection']!r}, expected "
            f"ProjectionType=ALL with no NonKeyAttributes key"
        )
        assert gsis[index]["IndexStatus"] == "ACTIVE", (
            f"index {index!r} reports {gsis[index]['IndexStatus']!r} on a table that reached "
            f"ACTIVE; indexes created WITH the table are active with it"
        )
    attrs = {a["AttributeName"]: a["AttributeType"] for a in desc["AttributeDefinitions"]}
    assert attrs == dict(_ATTRS), (
        f"AttributeDefinitions round-tripped as {attrs!r}, expected {dict(_ATTRS)!r} -- the numeric "
        f"CreationTime must stay 'N', and `Description`, which is indexed nowhere, must be absent"
    )
    assert desc["KeySchema"] == [{"AttributeName": "ContentId", "KeyType": "HASH"},
                                {"AttributeName": "TaskId", "KeyType": "RANGE"}], (
        f"the table key schema is {desc['KeySchema']!r}, expected ContentId HASH + TaskId RANGE"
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
