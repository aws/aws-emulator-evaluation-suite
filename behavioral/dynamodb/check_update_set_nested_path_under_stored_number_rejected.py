"""update-set-nested-path-under-stored-number-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-set-nested-path-under-stored-number-rejected"
GROUP = "update-expression-paths"
SERVICES = ["dynamodb"]

PATH_REFUSAL = (
    "ValidationException",
    "The document path provided in the update expression is invalid for update",
)


def _failure(op):
    """Return (code, message) of the refusal ``op`` raises; an accepted ``op`` fails the check."""
    try:
        reply = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateItem was accepted: {reply!r}")


def _cleanup_table(ddb, tname):
    try:
        ddb.delete_table(TableName=tname)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=tname, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SET through a one- or two-level dotted path under a stored number is refused as an
    invalid document path and writes nothing; the same paths under a stored map are set."""
    ddb = ctx.client("dynamodb")
    tname = ctx.unique_name("sim2real-numpath-")
    ddb.create_table(
        TableName=tname,
        AttributeDefinitions=[{"AttributeName": "order_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "order_id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _cleanup_table(ddb, tname))
    ddb.get_waiter("table_exists").wait(
        TableName=tname, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"order_id": {"S": "ord-5521"}}
    ddb.put_item(
        TableName=tname,
        Item={**key, "gross_kg": {"N": "12.5"}, "pkg_info": {"M": {"inner_box": {"M": {}}}}},
    )

    one_level = _failure(lambda: ddb.update_item(
        TableName=tname, Key=key,
        UpdateExpression="SET gross_kg.mass_unit = :u",
        ExpressionAttributeValues={":u": {"S": "kg"}},
    ))
    assert one_level == PATH_REFUSAL, (
        f"SET gross_kg.mass_unit on a number answered {one_level!r}"
    )

    two_level = _failure(lambda: ddb.update_item(
        TableName=tname, Key=key,
        UpdateExpression="SET gross_kg.inner_box.mass_unit = :u, audited_at = :u",
        ExpressionAttributeValues={":u": {"S": "kg"}},
    ))
    assert two_level == PATH_REFUSAL, (
        f"SET gross_kg.inner_box.mass_unit on a number answered {two_level!r}"
    )

    unchanged = ddb.get_item(TableName=tname, Key=key, ConsistentRead=True)["Item"]
    assert unchanged["gross_kg"] == {"N": "12.5"}, f"the number became {unchanged['gross_kg']!r}"
    assert "audited_at" not in unchanged, f"a refused update still wrote audited_at: {unchanged!r}"

    applied = ddb.update_item(
        TableName=tname, Key=key,
        UpdateExpression="SET pkg_info.mass_unit = :u, pkg_info.inner_box.mass_unit = :u",
        ExpressionAttributeValues={":u": {"S": "kg"}},
        ReturnValues="ALL_NEW",
    )["Attributes"]
    assert applied["pkg_info"] == {
        "M": {"mass_unit": {"S": "kg"}, "inner_box": {"M": {"mass_unit": {"S": "kg"}}}}
    }, f"SET under a map gave {applied['pkg_info']!r}"
    final = ddb.get_item(TableName=tname, Key=key, ConsistentRead=True)["Item"]
    assert final == applied, f"read-back {final!r} differs from ALL_NEW {applied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
