"""sdk-batch-write-item-task-with-26-requests-rejected-while-25-are-written."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-batch-write-item-task-with-26-requests-rejected-while-25-are-written"
GROUP = "sdk-integration"
SERVICES = ["dynamodb", "stepfunctions"]

_LIMIT = 25
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _scrub(text: str) -> str:
    """``text`` with only the request id and the SDK attempt count replaced."""
    text = re.sub(r"Request ID: [^;)]+", "Request ID: <id>", text)
    return re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)


def _remove_machine(sfn, arn: str) -> None:
    """Delete the state machine; wait until it reads DELETING or is gone.

    Every execution here was synchronous and has ended, so the deletion runs nothing as the role.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 60
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine neither DELETING nor gone 60 s after its delete")
        time.sleep(2)


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _machine(ctx, sfn, name: str, definition: dict, role_arn: str) -> str:
    """CreateStateMachine (EXPRESS), retried only while states.amazonaws.com cannot assume yet."""
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": name}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _remove_machine(sfn, a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _start(sfn, arn: str, payload: dict) -> dict:
    """StartSyncExecution, again only while the role or its inline policy is not in effect."""
    for attempt in range(8):
        out = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps(payload))
        cause = out.get("cause") or ""
        waiting = out["status"] == "FAILED" and (
            "AccessDenied" in cause or "is not authorized to assume the provided role" in cause)
        if not waiting or attempt == 7:
            return out
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _batch(table: str, prefix: str, count: int) -> dict:
    return {table: [{"PutRequest": {"Item": {"pk": {"S": f"{prefix}-{i:02d}"}}}}
                    for i in range(count)]}


def _keys(ddb, table: str) -> set:
    found = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        found |= {item["pk"]["S"] for item in page["Items"]}
    return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchWriteItem through the SDK task writes all 25 put requests at its limit, while 26 fail
    the task with DynamoDB's validation error and write none of the 26 items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    table = ctx.unique_name("sim2real-xsvc-bwi-")
    role = ctx.unique_name("sim2real-xsvc-bwi-role-")
    machine = ctx.unique_name("sim2real-xsvc-bwi-sm-")

    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": table}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": role}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:BatchWriteItem",
                       "Resource": table_arn}],
    }))

    definition = {
        "StartAt": "Write",
        "States": {
            "Write": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:dynamodb:batchWriteItem",
                "Parameters": {"RequestItems.$": "$.items"},
                "End": True,
            },
        },
    }
    arn = _machine(ctx, sfn, machine, definition, role_arn)

    # At the limit: 25 put requests succeed, nothing is left unprocessed, and all 25 are stored.
    at_limit = _start(sfn, arn, {"items": _batch(table, "ok", _LIMIT)})
    assert at_limit["status"] == "SUCCEEDED", (
        f"25 requests ended {at_limit['status']!r}: {at_limit.get('error')!r} "
        f"{at_limit.get('cause')!r}")
    result = json.loads(at_limit["output"])
    assert result.get("UnprocessedItems") == {}, f"25 requests left {result!r}"
    stored = _keys(ddb, table)
    want = {f"ok-{i:02d}" for i in range(_LIMIT)}
    assert stored == want, f"after 25 requests the table holds {sorted(stored)!r}"

    # One past the limit: DynamoDB refuses the whole request and the task fails with its error.
    over = _start(sfn, arn, {"items": _batch(table, "over", _LIMIT + 1)})
    assert over["status"] == "FAILED", f"26 requests ended {over['status']!r}: {over!r}"
    cause = _scrub(over.get("cause") or "")
    got = (over.get("error"), cause)
    expected = (
        "DynamoDb.DynamoDbException",
        f"1 validation error detected: Value at 'RequestItems.{table}.member' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT} (Service: DynamoDb, "
        "Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    )
    assert got == expected, f"26 requests failed with {got!r}, expected {expected!r}"
    after = _keys(ddb, table)
    assert after == want, f"the refused batch changed the table to {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
