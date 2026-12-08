"""delete-table-with-pending-policy-update-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-table-with-pending-policy-update-rejected"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]

_BLOCKED_HEAD = "Attempt to change a resource which is still in use: Table: "
_BLOCKED_TAIL = " has a pending resource-based policy update."
_MISSING_HEAD = "Requested resource not found: Table: "
_MISSING_TAIL = " not found"


def _code_and_message(fn) -> tuple[str, str]:
    """The error ``fn`` raises as ``(code, message)``; raises if ``fn`` succeeds instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {answer!r}")


def _remove(ddb, name: str) -> None:
    """Delete the table, backing off while its policy update is pending, then wait it out."""
    pause = 2.0
    for attempt in range(10):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTable sent while a just-put resource policy is still pending is refused as in use;
    the table stays ACTIVE and serves reads, and once the update settles the delete goes through.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-dtpend-")

    created = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(lambda: _remove(ddb, name))
    table_arn = created["TableArn"]
    arn_shape = rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(name)}"
    assert re.fullmatch(arn_shape, table_arn), f"CreateTable returned TableArn {table_arn!r}"
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    ddb.put_item(TableName=name, Item={"id": {"S": "kept"}, "n": {"N": "7"}})

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnerQuery",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "dynamodb:Query",
            "Resource": table_arn,
        }],
    }
    revision = ddb.put_resource_policy(ResourceArn=table_arn, Policy=json.dumps(policy))["RevisionId"]
    assert re.fullmatch(r"[0-9]{1,255}", revision), (
        f"PutResourcePolicy returned RevisionId {revision!r}"
    )

    code, message = _code_and_message(lambda: ddb.delete_table(TableName=name))
    assert (
        code == "ResourceInUseException"
        and message.startswith(_BLOCKED_HEAD)
        and message.endswith(_BLOCKED_TAIL)
    ), f"DeleteTable right after PutResourcePolicy answered {(code, message)!r}"

    status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    assert status == "ACTIVE", f"after the refused delete the table is {status!r}, not ACTIVE"
    item = ddb.get_item(TableName=name, Key={"id": {"S": "kept"}}, ConsistentRead=True).get("Item")
    assert item == {"id": {"S": "kept"}, "n": {"N": "7"}}, (
        f"after the refused delete the item reads back as {item!r}"
    )

    _remove(ddb, name)
    code, message = _code_and_message(lambda: ddb.describe_table(TableName=name))
    assert (
        code == "ResourceNotFoundException"
        and message.startswith(_MISSING_HEAD)
        and message.endswith(_MISSING_TAIL)
    ), f"DescribeTable after the settled delete answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
