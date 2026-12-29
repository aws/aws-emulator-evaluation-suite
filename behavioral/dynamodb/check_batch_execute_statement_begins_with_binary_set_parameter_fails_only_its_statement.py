"""batch-execute-statement-begins-with-binary-set-parameter-fails-only-its-statement."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-begins-with-binary-set-parameter-fails-only-its-statement"
GROUP = "partiql"
SERVICES = ["dynamodb"]


def _cleanup_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In one BatchExecuteStatement, an UPDATE whose begins_with takes a Binary Set parameter fails
    in its own response entry and leaves its item alone, while the Binary-prefix UPDATE beside it applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchExecuteStatement.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.beginswith.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bxbs-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _cleanup_table(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    rows = {
        "frame-a": {"pk": {"S": "frame-a"}, "hdr": {"B": b"\x89PNG\r\n"}, "seen": {"BOOL": False}},
        "frame-b": {"pk": {"S": "frame-b"}, "hdr": {"B": b"\x89PNG\r\n"}, "seen": {"BOOL": False}},
    }
    for item in rows.values():
        ddb.put_item(TableName=table, Item=item)

    def mark(pk: str) -> str:
        return f"UPDATE \"{table}\" SET seen = true WHERE pk = '{pk}' AND begins_with(hdr, ?)"

    out = ddb.batch_execute_statement(
        Statements=[
            {"Statement": mark("frame-a"), "Parameters": [{"BS": [b"\x89PNG"]}]},
            {"Statement": mark("frame-b"), "Parameters": [{"B": b"\x89PNG"}]},
        ]
    )["Responses"]
    assert len(out) == 2, f"two statements produced {len(out)} response entries: {out!r}"

    err = out[0].get("Error")
    assert err is not None, f"the Binary Set parameter statement reported no error: {out[0]!r}"
    got = (err.get("Code"), err.get("Message"))
    assert got == (
        "ValidationError",
        "Incorrect operand type for operator or function; operator or function: begins_with, operand type: BS",
    ), f"the Binary Set parameter statement's entry carried {got!r}"
    assert "Error" not in out[1], f"the Binary-prefix statement reported an error: {out[1]!r}"

    first = ddb.get_item(TableName=table, Key={"pk": {"S": "frame-a"}}, ConsistentRead=True).get("Item")
    assert first == rows["frame-a"], f"the failed statement's item reads {first!r}, expected it unchanged"
    second = ddb.get_item(TableName=table, Key={"pk": {"S": "frame-b"}}, ConsistentRead=True).get("Item")
    want = {**rows["frame-b"], "seen": {"BOOL": True}}
    assert second == want, f"the Binary-prefix statement's item reads {second!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
