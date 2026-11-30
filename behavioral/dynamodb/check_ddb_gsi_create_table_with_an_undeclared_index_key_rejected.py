"""ddb-gsi-create-table-with-an-undeclared-index-key-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-create-table-with-an-undeclared-index-key-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

#: The six indexes the table declares, in declaration order: (name, hash key, range key or None).
#: TaskStatus backs two of them in two different roles -- HASH on TaskStatus_CreationTime, RANGE on
#: AssignedTo_TaskStatus -- so dropping it from AttributeDefinitions breaks both at once.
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
    """A CreateTable whose index names an attribute missing from AttributeDefinitions is refused
    with the exact message naming the first invalid index's whole key schema, and leaves no table
    behind -- even when the missing attribute backs a second index in a different key role."""
    ddb = ctx.client("dynamodb")
    doomed = ctx.unique_name("sim2real-ddbgsi-bad-")

    # Break exactly one thing: drop TaskStatus from AttributeDefinitions while it still backs the
    # HASH key of one index and the RANGE key of another. Cleanup is registered BEFORE the create,
    # because a target that wrongly ACCEPTS it leaves a real table behind and the assertion below
    # would abort before any cleanup could be registered.
    ctx.on_cleanup(lambda: _drop_if_present(ctx, doomed))
    partial = [{"AttributeName": n, "AttributeType": t} for n, t in _ATTRS if n != "TaskStatus"]
    code, message = _error(lambda: ddb.create_table(
        TableName=doomed,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "ContentId", "KeyType": "HASH"},
                   {"AttributeName": "TaskId", "KeyType": "RANGE"}],
        AttributeDefinitions=partial,
        BillingMode="PAY_PER_REQUEST",
        GlobalSecondaryIndexes=_index_defs()))
    assert code == "ValidationException", (
        f"a create whose index keys on an undeclared attribute raised {code!r}, expected "
        f"'ValidationException'"
    )
    expected_msg = (
        "One or more parameter values were invalid: Some index key attributes are not defined "
        "in AttributeDefinitions. Keys: [TaskStatus, CreationTime], AttributeDefinitions: "
        "[CreationTime, AssignedTo, ContentId, TaskId, Priority]"
    )
    assert message == expected_msg, (
        f"got message {message!r}, expected {expected_msg!r} -- on the FIRST invalid index "
        f"(TaskStatus_CreationTime, HASH=TaskStatus RANGE=CreationTime) real AWS reports that "
        f"index's whole key schema, not just the one missing attribute"
    )

    # The effect is absent: no table of that name exists.
    absent, absent_msg = _error(lambda: ddb.describe_table(TableName=doomed))
    assert absent == "ResourceNotFoundException", (
        f"DescribeTable on the rejected name answered {absent!r}, expected "
        f"'ResourceNotFoundException' -- a rejected create must leave nothing behind"
    )
    expected_absent_msg = f"Requested resource not found: Table: {doomed} not found"
    assert absent_msg == expected_absent_msg, (
        f"got message {absent_msg!r}, expected {expected_absent_msg!r}"
    )

    # The positive control: the SAME index definitions with the complete declarations succeed, and
    # TaskStatus resolves correctly in both of its roles.
    good = _create_table(ctx, "sim2real-ddbgsi-good-")
    gsis = ddb.describe_table(TableName=good)["Table"]["GlobalSecondaryIndexes"]
    names = {g["IndexName"] for g in gsis}
    assert names == {i for i, _h, _r in _INDEXES}, (
        f"the control create produced indexes {sorted(names)!r}, expected all six -- the index "
        f"definitions are right, only the declaration list was incomplete"
    )
    by_name = {g["IndexName"]: g["KeySchema"] for g in gsis}
    hash_role = {k["AttributeName"] for k in by_name["TaskStatus_CreationTime"]
                 if k["KeyType"] == "HASH"}
    range_role = {k["AttributeName"] for k in by_name["AssignedTo_TaskStatus"]
                  if k["KeyType"] == "RANGE"}
    assert hash_role == {"TaskStatus"} and range_role == {"TaskStatus"}, (
        f"expected TaskStatus as HASH on TaskStatus_CreationTime and RANGE on "
        f"AssignedTo_TaskStatus, got hash={hash_role!r} range={range_role!r} -- when fully "
        f"declared, the same attribute serves both roles"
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call SUCCEEDED; real AWS rejects it: {result!r}")


def _drop_if_present(ctx, table: str) -> None:
    """Delete *table* if a wrongly-accepted create left one behind; raises on any other failure."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("dynamodb").delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
