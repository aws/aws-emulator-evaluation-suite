"""delete-resource-policy-right-after-put-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-right-after-put-rejected"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]

#: Bound on each wait for the policy write to settle, several times the 15 s the guide states.
_WAIT_S = 120


def _error_of(fn) -> tuple:
    """(code, message) raised by ``fn``; raises if ``fn`` succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _read_revision(ddb, arn: str):
    """The served RevisionId, or None while GetResourcePolicy answers PolicyNotFoundException."""
    try:
        return ddb.get_resource_policy(ResourceArn=arn)["RevisionId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PolicyNotFoundException":
            return None
        raise


def _until(probe, want, what: str):
    """Poll ``probe()`` every 2 s until it equals ``want``; raise after the wait bound."""
    stop = time.monotonic() + _WAIT_S
    while True:
        seen = probe()
        if seen == want:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: last read {seen!r}, wanted {want!r}")
        time.sleep(2)


def _delete_once_free(ddb, arn: str) -> None:
    """DeleteResourcePolicy, resent every 2 s while the table is still busy, at most 30 times."""
    stop = time.monotonic() + _WAIT_S
    for _ in range(30):
        try:
            ddb.delete_resource_policy(ResourceArn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or time.monotonic() > stop:
                raise
        time.sleep(2)
    raise AssertionError("DeleteResourcePolicy stayed refused for 30 attempts")


def _remove_table(ddb, table: str) -> None:
    """Delete the table, backing off while a policy change is pending, and wait for it to go."""
    for n in range(10):
        try:
            ddb.delete_table(TableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or n == 9:
                raise
            time.sleep(min(10.0, 2 ** n))
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


# timing:real-time — cooldown: 15 s https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """DeleteResourcePolicy sent right after a successful PutResourcePolicy on the table is refused
    and the policy stays served; after the table settles the delete succeeds and the policy is gone.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rbp-delwin-")
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    doc = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{arn.split(':')[1]}:iam::{ctx.account}:root"},
            "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
            "Resource": arn,
        }],
    })
    revision = ddb.put_resource_policy(ResourceArn=arn, Policy=doc)["RevisionId"]

    got = _error_of(lambda: ddb.delete_resource_policy(ResourceArn=arn))
    assert got == (
        "ResourceInUseException",
        "Attempt to change a resource which is still in use: Table is pending previous "
        f"resource-based policy update: {table}",
    ), f"deleting the policy right after its put gave {got!r}"

    _until(lambda: _read_revision(ddb, arn), revision,
           "the policy the refused delete targeted must still be served")

    _delete_once_free(ddb, arn)
    _until(lambda: _read_revision(ddb, arn), None,
           "after the settled delete GetResourcePolicy must answer PolicyNotFoundException")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
