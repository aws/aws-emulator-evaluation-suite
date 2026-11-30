"""ddb-ltr-describe-table-with-another-regions-arn-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-describe-table-with-another-regions-arn-rejected"
GROUP = "table-inventory-negative"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeTable given a table ARN naming another region is ValidationException there; the same ARN in its own region succeeds.

    A caller that collects ARNs from every region and replays them against one endpoint looks correct against a global store and wrong against AWS, which validates the ARN's region against the endpoint.
    """
    other = _other_region(ctx)
    here = ctx.client("dynamodb")
    there = ctx.client("dynamodb", region=other)
    name = ctx.unique_name("sim2real-ddb-ltr-xarn-")
    _create(ctx, there, name)
    arn = _active(there, name)["TableArn"]
    assert arn.split(":")[3] == other, f"the {other} table's ARN is {arn!r}"

    got = _error(lambda: here.describe_table(TableName=arn))
    want = ("ValidationException", f"1 validation error detected: Invalid AWS region in '{arn}'")
    assert got == want, f"DescribeTable in {ctx.region} with the {other} ARN {arn!r} answered {got!r}, expected {want!r}"
    own = there.describe_table(TableName=arn)["Table"]
    assert (own["TableName"], own["TableStatus"]) == (name, "ACTIVE"), (
        f"describing the ARN in its own region returned {own.get('TableName')!r} / {own.get('TableStatus')!r}"
    )


_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str, *, provisioned: bool = False) -> dict:
    """Create a one-key table and register its delete straight after; returns the create response."""
    kw = dict(TableName=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **_KEY)
    if provisioned:
        kw.update(BillingMode="PROVISIONED",
                  ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5})
    else:
        kw["BillingMode"] = "PAY_PER_REQUEST"
    resp = ddb.create_table(**kw)
    ctx.on_cleanup(lambda: _drop(ddb, name))
    return resp


def _drop(ddb, name: str) -> None:
    """Teardown: a CREATING table refuses DeleteTable, so wait for it to settle first (bounded)."""
    from botocore.exceptions import ClientError

    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "DELETING":
            return
        if status != "ACTIVE":
            ddb.get_waiter("table_exists").wait(TableName=name,
                                                WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _active(ddb, name: str) -> dict:
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return ddb.describe_table(TableName=name)["Table"]


def _error(fn) -> tuple:
    """The (code, message) fn() raises; an AssertionError when it succeeds (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _other_region(ctx) -> str:
    """The scenario's second region: us-east-1, unless the account already runs there."""
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
