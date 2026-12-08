"""resource-policy-delete-inside-its-update-block-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'resource-policy-delete-inside-its-update-block-rejected'
GROUP = 'resource-policy'
SERVICES = ['dynamodb']


def _refused_with(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _remove_table(ddb, name: str) -> None:
    """DeleteTable, retried while a policy change is still pending, then wait until it is gone."""
    backoff = 2.0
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
            time.sleep(backoff)
            backoff = min(backoff * 2, 8.0)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _policy_state(ddb, arn: str) -> str:
    """The served RevisionId, or the error code GetResourcePolicy answers with."""
    try:
        return ddb.get_resource_policy(ResourceArn=arn)["RevisionId"]
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code != "PolicyNotFoundException":
            raise
        return code


def _await_state(ddb, arn: str, want: str, *, budget_s: float = 60.0) -> None:
    """Poll GetResourcePolicy until it serves ``want``; the read is eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _policy_state(ddb, arn)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetResourcePolicy still answered {seen!r} after {budget_s}s, expected {want!r}"
            )
        time.sleep(1.0)


# timing:real-time — cooldown: 15 s https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-considerations.html
@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """Deleting a table's resource policy right after it was put is refused and the policy stays
    attached; the same delete succeeds once the update block has passed and the policy is gone.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-considerations.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rbp-delblock-")
    desc = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = desc["TableArn"]

    partition = arn.split(":")[1]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "dynamodb:DescribeTable",
            "Resource": arn,
        }],
    }
    revision = ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(policy))["RevisionId"]

    refused = _refused_with(lambda: ddb.delete_resource_policy(ResourceArn=arn))
    assert refused == (
        "ResourceInUseException",
        "Attempt to change a resource which is still in use: "
        f"Table is pending previous resource-based policy update: {table}",
    ), f"deleting the policy right after its put gave {refused!r}"

    _await_state(ddb, arn, revision)

    backoff = 2.0
    for attempt in range(10):
        try:
            ddb.delete_resource_policy(ResourceArn=arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(backoff)
        backoff = min(backoff * 2, 4.0)

    _await_state(ddb, arn, "PolicyNotFoundException")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
