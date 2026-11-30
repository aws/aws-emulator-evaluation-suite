"""vvd-key-schema-attribute-without-definition-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-key-schema-attribute-without-definition-rejected"
GROUP = "table-substrate"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key element with no attribute definition is still refused when AttributeDefinitions has
    the same length as KeySchema, so the count matching the size cannot mask the name mismatch."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-vvd-def-")
    ctx.on_cleanup(lambda: _drop(ddb, name))

    def bad_create():
        ddb.create_table(
            TableName=name,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": "PK", "AttributeType": "S"},
                {"AttributeName": "EXTRA", "AttributeType": "S"},
            ],
            KeySchema=[
                {"AttributeName": "PK", "KeyType": "HASH"},
                {"AttributeName": "SK", "KeyType": "RANGE"},
            ],
        )

    code, message = _error(bad_create)
    assert code == "ValidationException", (
        f"a same-size but mismatched key/definition set raised {code!r}"
    )
    expected_msg = (
        "One or more parameter values were invalid: Some index key attributes are not defined in "
        "AttributeDefinitions. Keys: [SK, PK], AttributeDefinitions: [EXTRA, PK]"
    )
    assert message == expected_msg, f"expected message {expected_msg!r}, got {message!r}"

    exists_code, exists_msg = _error(lambda: ddb.describe_table(TableName=name))
    assert exists_code == "ResourceNotFoundException", (
        f"a rejected CreateTable must not leave a table behind, got {exists_code!r}"
    )
    expected_nf = f"Requested resource not found: Table: {name} not found"
    assert exists_msg == expected_nf, f"expected message {expected_nf!r}, got {exists_msg!r}"

    # Positive control: the matched pair is accepted once AttributeDefinitions and KeySchema agree.
    t = _pk_sk_table(ddb, name)
    assert [k["AttributeName"] for k in t["KeySchema"]] == ["PK", "SK"], (
        f"the control table keys are {t['KeySchema']!r}"
    )
    assert {a["AttributeName"] for a in t["AttributeDefinitions"]} == {"PK", "SK"}, (
        f"the control table definitions are {t['AttributeDefinitions']!r}"
    )


# ===== helpers =====
def _error(fn):
    """Call fn(); return the botocore (Error.Code, Error.Message). An unexpected SUCCESS raises,
    since acceptance by an over-permissive target is a stronger finding than any code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a ClientError, but the call succeeded: {result!r}")


def _drop(ddb, name: str) -> None:
    """Delete the table; absence is success, any other failure raises so a leak is visible."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _pk_sk_table(ddb, name: str) -> dict:
    """The matched-pair control table: string PK hash, string SK range, on-demand."""
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "PK", "AttributeType": "S"},
                              {"AttributeName": "SK", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"},
                   {"AttributeName": "SK", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST")
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return ddb.describe_table(TableName=name)["Table"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
