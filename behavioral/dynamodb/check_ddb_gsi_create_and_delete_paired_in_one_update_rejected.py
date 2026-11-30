"""ddb-gsi-create-and-delete-paired-in-one-update-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-create-and-delete-paired-in-one-update-rejected"
GROUP = "negative-classes"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Six indexes at CREATE time are legal; pairing a Create with a Delete in ONE UpdateTable is
    refused with the same limit a double-Create hits, and neither side of the pair takes effect.
    """
    ddb = ctx.client("dynamodb")
    # Positive control: all six indexes ARE accepted in a single CreateTable.
    name = _create_table(ctx, "sim2real-ddbgsi-onln-")
    before = {g["IndexName"] for g in
              ddb.describe_table(TableName=name)["Table"]["GlobalSecondaryIndexes"]}
    assert before == {i for i, _h, _r in _INDEXES}, (
        f"the create produced indexes {sorted(before)!r}, expected all six -- the control has to "
        f"hold before the rejection means anything"
    )

    # Break exactly one thing: pair one online Create with one online Delete in the same request.
    # The limit is on concurrent online index OPERATIONS, not specifically on two Creates, so a
    # Create+Delete pair must be refused by the same rule a double-Create is.
    attribute_defs = [{"AttributeName": n, "AttributeType": t} for n, t in _ATTRS]
    attribute_defs.append({"AttributeName": "Description", "AttributeType": "S"})
    got = _error_code_and_message(lambda: ddb.update_table(
        TableName=name,
        AttributeDefinitions=attribute_defs,
        GlobalSecondaryIndexUpdates=[
            {"Create": {"IndexName": "DescriptionIndex",
                        "KeySchema": [{"AttributeName": "Description", "KeyType": "HASH"}],
                        "Projection": {"ProjectionType": "KEYS_ONLY"}}},
            {"Delete": {"IndexName": "TaskId"}},
        ]))
    expected = ("LimitExceededException",
                "Subscriber limit exceeded: Only 1 online index can be created or deleted "
                "simultaneously per table")
    assert got == expected, (
        f"pairing a Create with a Delete in one UpdateTable raised {got!r}, expected {expected!r} "
        f"-- and NOT ValidationException, which is what a request-shape check would give"
    )

    # The effect is absent on BOTH sides of the pair: the delete did not go through either.
    after = {g["IndexName"] for g in
             ddb.describe_table(TableName=name)["Table"]["GlobalSecondaryIndexes"]}
    assert after == before, (
        f"the index set is {sorted(after)!r} after the rejected update, expected the untouched "
        f"{sorted(before)!r} -- a rejected Create+Delete pair must leave both sides alone"
    )
    assert "DescriptionIndex" not in after and "TaskId" in after, (
        f"one side of the rejected pair took effect anyway: {sorted(after)!r}"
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
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _error_code_and_message(fn) -> tuple:
    """The (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
