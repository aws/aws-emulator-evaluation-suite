"""read-then-put-workflow-overwrites-a-change-made-between-its-read-and-write."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-then-put-workflow-overwrites-a-change-made-between-its-read-and-write"
GROUP = "data-consistency"
SERVICES = ["dynamodb", "stepfunctions"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_table(ddb, name: str) -> None:
    _teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _delete_state_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is DELETING or gone.

    Its execution was stopped or ended first, so nothing the deletion runs still uses the role.
    """
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 30s after its delete")


def _stop_if_running(sfn, arn: str) -> None:
    """Stop the execution if it still runs, so no task reads a table that is being deleted."""
    if sfn.describe_execution(executionArn=arn)["status"] != "RUNNING":
        return
    sfn.stop_execution(executionArn=arn, error="Teardown", cause="cleanup")
    deadline = time.monotonic() + 30
    while sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING 30s after StopExecution")
        time.sleep(2)


def _exited(sfn, arn: str, state: str) -> bool:
    """Whether the execution's history records that ``state`` has exited."""
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn):
        for event in page["events"]:
            if event["type"] == "TaskStateExited" and \
                    event["stateExitedEventDetails"]["name"] == state:
                return True
    return False


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A workflow that reads an item, then puts a value derived from that read, overwrites a change
    another writer made between its read and its write: the item ends as the workflow wrote it.
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    table = ctx.unique_name("sim2real-xsvc-ledger-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    ddb.put_item(TableName=table, Item={"pk": {"S": "account"}, "balance": {"N": "100"}})
    ddb.put_item(TableName=table, Item={"pk": {"S": "gate"}, "open": {"BOOL": False}})

    role = ctx.unique_name("sim2real-xsvc-ledgersm-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="ledger-rw",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
                           "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="ledger-rw"), "NoSuchEntity"))

    def get(key: str, selector: dict, result_path: str, nxt: str) -> dict:
        return {
            "Type": "Task", "Resource": "arn:aws:states:::dynamodb:getItem",
            "Parameters": {"TableName": table, "Key": {"pk": {"S": key}}, "ConsistentRead": True},
            "ResultSelector": selector, "ResultPath": result_path, "Next": nxt,
        }

    # The gate loop holds the workflow between its read and its write until the check opens it.
    definition = json.dumps({
        "StartAt": "ReadAccount",
        "TimeoutSeconds": 240,
        "States": {
            "ReadAccount": get("account", {"balance.$": "$.Item.balance.N"}, "$.read", "CheckGate"),
            "CheckGate": get("gate", {"open.$": "$.Item.open.BOOL"}, "$.gate", "GateOpen"),
            "GateOpen": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.gate.open", "BooleanEquals": True,
                             "Next": "WriteAccount"}],
                "Default": "Hold",
            },
            "Hold": {"Type": "Wait", "Seconds": 2, "Next": "CheckGate"},
            "WriteAccount": {
                "Type": "Task", "Resource": "arn:aws:states:::dynamodb:putItem",
                "Parameters": {
                    "TableName": table,
                    "Item": {"pk": {"S": "account"}, "balance": {"N.$": "$.read.balance"},
                             "writer": {"S": "workflow"}},
                },
                "ResultPath": None,
                "End": True,
            },
        },
    })
    sm_name = ctx.unique_name("sim2real-xsvc-ledgersm-")
    delay = 2.0
    for attempt in range(10):
        try:
            sm_arn = sfn.create_state_machine(
                name=sm_name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(lambda: _delete_state_machine(sfn, sm_arn))
    # fixed-wait: IAM exposes no signal that a new role is assumable by the Task's service call.
    time.sleep(15)

    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("ledger-"), input="{}")["executionArn"]
    ctx.on_cleanup(lambda: _stop_if_running(sfn, exec_arn))

    deadline = time.monotonic() + 60
    while not _exited(sfn, exec_arn, "ReadAccount"):
        status = sfn.describe_execution(executionArn=exec_arn)["status"]
        assert status == "RUNNING", f"execution ended {status!r} before its read finished"
        if time.monotonic() > deadline:
            raise AssertionError("the workflow's read did not finish within 60s")
        time.sleep(1)

    # Another writer changes the item after the workflow read it and before it writes.
    changed = ddb.update_item(
        TableName=table, Key={"pk": {"S": "account"}},
        UpdateExpression="SET balance = :b, note = :n",
        ExpressionAttributeValues={":b": {"N": "250"}, ":n": {"S": "deposit"}},
        ReturnValues="ALL_NEW",
    )["Attributes"]
    assert changed == {"pk": {"S": "account"}, "balance": {"N": "250"}, "note": {"S": "deposit"}}, (
        f"the concurrent update produced {changed!r}"
    )
    ddb.put_item(TableName=table, Item={"pk": {"S": "gate"}, "open": {"BOOL": True}})

    deadline = time.monotonic() + 120
    while (desc := sfn.describe_execution(executionArn=exec_arn))["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING 120s after the gate opened")
        time.sleep(2)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    assert json.loads(desc["output"])["read"] == {"balance": "100"}, (
        f"the workflow's read carried {json.loads(desc['output']).get('read')!r}, expected 100"
    )

    final = ddb.get_item(TableName=table, Key={"pk": {"S": "account"}}, ConsistentRead=True)
    assert final["Item"] == {
        "pk": {"S": "account"}, "balance": {"N": "100"}, "writer": {"S": "workflow"},
    }, f"after the workflow's write the item is {final.get('Item')!r}, expected the stale 100"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
