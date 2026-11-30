"""create-table-tag-value-over-256-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-tag-value-over-256-characters-rejected"
GROUP = "tagging"
SERVICES = ["dynamodb"]

_KEY = [{"AttributeName": "id", "KeyType": "HASH"}]
_ATTRS = [{"AttributeName": "id", "AttributeType": "S"}]


def _refusal(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop(ddb, name: str) -> None:
    """Delete one table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _until_active(ddb, name: str) -> dict:
    """Poll DescribeTable until the table is ACTIVE; raise with the last status otherwise."""
    status = None
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        table = ddb.describe_table(TableName=name)["Table"]
        status = table["TableStatus"]
        if status == "ACTIVE":
            return table
        time.sleep(2)
    raise AssertionError(f"table never reached ACTIVE; last status {status!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateTable keeps an empty and a 256-character tag value verbatim and refuses a
    257-character one with ValidationException, creating no table for the refused request.
    """
    ddb = ctx.client("dynamodb")
    widest = "v" * 256

    kept = ctx.unique_name("sim2real-tagval-ok-")
    ddb.create_table(
        TableName=kept, KeySchema=_KEY, AttributeDefinitions=_ATTRS,
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK},
              {"Key": "blank", "Value": ""},
              {"Key": "widest", "Value": widest}],
    )
    ctx.on_cleanup(lambda name=kept: _drop(ddb, name))
    arn = _until_active(ddb, kept)["TableArn"]

    stored = {}
    want = {"sim2real": CHECK, "blank": "", "widest": widest}
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        stored = {t["Key"]: t["Value"]
                  for t in ddb.list_tags_of_resource(ResourceArn=arn).get("Tags", [])}
        if stored == want:
            break
        time.sleep(2)
    assert stored == want, (
        f"tags read back as {{key: len(value)}} {({k: len(v) for k, v in stored.items()})!r}, "
        f"expected {({k: len(v) for k, v in want.items()})!r}"
    )

    refused = ctx.unique_name("sim2real-tagval-long-")
    too_long = "v" * 257
    got = _refusal(lambda: ddb.create_table(
        TableName=refused, KeySchema=_KEY, AttributeDefinitions=_ATTRS,
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "widest", "Value": too_long}],
    ))
    # Registered in case the target accepted the request despite the refusal assertion below.
    ctx.on_cleanup(lambda name=refused: _drop(ddb, name))
    expected = ("ValidationException", f"The Tag Value provided is invalid, Value: {too_long}")
    assert got == expected, f"257-character tag value: expected {expected!r}, got {got!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=refused))
    gone = ("ResourceNotFoundException", f"Requested resource not found: Table: {refused} not found")
    assert absent == gone, (
        f"the refused CreateTable left a table behind: expected {gone!r}, got {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
