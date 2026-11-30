"""list-tags-of-resource-arn-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-of-resource-arn-length-bounds-rejected"
GROUP = "tagging-validation"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted but should have been refused: {out!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    """Delete the table once it is settled and wait until it is gone."""
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _tag_map(ddb, arn: str) -> dict:
    """Every tag ListTagsOfResource reports for ``arn``, following NextToken."""
    found, token = {}, None
    while True:
        page = ddb.list_tags_of_resource(ResourceArn=arn, **({"NextToken": token} if token else {}))
        found.update({t["Key"]: t["Value"] for t in page.get("Tags", [])})
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsOfResource refuses an empty ResourceArn and one padded to 1283 or 1284 characters
    with a ValidationException, while the table's own ARN lists the tags it was created with.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-tagarn-")
    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "colour", "Value": "teal"}],
    )["TableDescription"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arn = created["TableArn"]
    assert arn == f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}", (
        f"CreateTable returned a TableArn of {len(arn)} characters not of the table form"
    )

    # At and past the 1283-character bound the ARN-form rule answers, naming the value sent.
    for size in (1283, 1284):
        padded = arn + "/" + "x" * (size - 1 - len(arn))
        assert len(padded) == size, f"the padded ARN is {len(padded)} characters, expected {size}"
        got = _refusal(lambda v=padded: ddb.list_tags_of_resource(ResourceArn=v))
        assert got == (
            "ValidationException",
            "One or more parameter values were invalid: Provided Arn is not a DynamoDB resource "
            f"arn: {padded}",
        ), f"a {size}-character ResourceArn answered {got[0]!r} with a {len(got[1])}-character message"

    got = _refusal(lambda: unchecked.list_tags_of_resource(ResourceArn=""))
    assert got == (
        "ValidationException",
        "One or more parameter values were invalid: ARNs must start with 'arn:': ",
    ), f"an empty ResourceArn answered {got!r}"

    # Positive control: the same read naming the table's own ARN.
    want = {"sim2real": CHECK, "colour": "teal"}
    deadline = time.monotonic() + 90
    listed = _tag_map(ddb, arn)
    while listed != want:
        assert time.monotonic() < deadline, f"the table's tags never read back as {want!r}: {listed!r}"
        time.sleep(3)
        listed = _tag_map(ddb, arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
