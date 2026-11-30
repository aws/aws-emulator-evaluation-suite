"""vvd-second-hash-key-element-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-second-hash-key-element-rejected"
GROUP = "table-substrate"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A two-element key schema whose second element is HASH, not RANGE, is refused with no
    table created; the identical schema with RANGE second is accepted."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-vvd-hh-")
    ctx.on_cleanup(lambda: _drop(ddb, name))
    defs = [{"AttributeName": "PK", "AttributeType": "S"}, {"AttributeName": "SK", "AttributeType": "S"}]

    code, message = _error(lambda: ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", AttributeDefinitions=defs,
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"},
                   {"AttributeName": "SK", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    assert code == "ValidationException", f"two HASH key elements raised {code!r}"
    expected = "Invalid KeySchema: The second KeySchemaElement is not a RANGE key type"
    assert message == expected, f"two HASH key elements: message {message!r}, expected {expected!r}"
    code, message = _error(lambda: ddb.describe_table(TableName=name))
    assert code == "ResourceNotFoundException", f"after the refusal DescribeTable answered {code!r}"
    expected = f"Requested resource not found: Table: {name} not found"
    assert message == expected, f"after the refusal DescribeTable message was {message!r}, expected {expected!r}"

    # Positive control: HASH then RANGE is accepted.
    t = _pk_sk_table(ctx, ddb, name)
    assert [k["KeyType"] for k in t["KeySchema"]] == ["HASH", "RANGE"], f"the control key types are {t['KeySchema']!r}"


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the AWS error fn() raises. A call that SUCCEEDS is the strongest
    finding a negative can make, so it raises rather than returning a falsy sentinel."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it: {result!r}")


def _drop(ddb, name: str) -> None:
    """Delete a table, waiting out CREATING; raises if the delete does not succeed."""
    from botocore.exceptions import ClientError

    for _ in range(40):
        try:
            ddb.delete_table(TableName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException":
                raise
            time.sleep(3)
    raise TimeoutError(f"could not delete table {name}: still ResourceInUseException after waiting")


def _pk_sk_table(ctx, ddb, name: str) -> dict:
    """The trajectory's table: string PK hash, string SK range, on-demand. Cleanup registered
    immediately, then waited to ACTIVE with the table_exists waiter."""
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "PK", "AttributeType": "S"},
                              {"AttributeName": "SK", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"},
                   {"AttributeName": "SK", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
