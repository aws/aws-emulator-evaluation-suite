"""put-item-task-missing-item-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-task-missing-item-rejected"
GROUP = "dynamodb-integration"
SERVICES = ["dynamodb", "stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name,
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 100})


def _writer(table: str, params: dict) -> dict:
    """One putItem Task on ``table`` with the given extra Parameters."""
    return {"StartAt": "Write", "States": {"Write": {
        "Type": "Task", "Resource": "arn:aws:states:::dynamodb:putItem",
        "Parameters": {"TableName": table, **params}, "End": True,
    }}}


def _create(sfn, name: str, definition: dict, role_arn: str):
    """``create_state_machine``, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _refusal(ctx, sfn, fn) -> tuple:
    """``(code, message)`` of the refused call; an acceptance is torn down, then raises."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = made["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    raise AssertionError("a putItem Task with no Item was accepted at create")


def _finish(sfn, execution_arn: str) -> dict:
    """Poll the execution until it leaves RUNNING."""
    deadline = time.monotonic() + 180
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 180s: {desc['status']!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateStateMachine refuses a putItem Task with no Item, naming the field, and creates
    nothing; supplying Item through a path instead is accepted and writes the item.
    """
    ddb = ctx.client("dynamodb")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-sfnnoitem-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-sfnnoitem-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="write"),
                             "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new inline policy is effective; the retry still gates.
    time.sleep(10)

    control_name = ctx.unique_name("sim2real-sfnnoitem-ok-")
    control = _create(sfn, control_name, _writer(table, {"Item.$": "$.row"}),
                      role_arn)["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=control),
                             "StateMachineDoesNotExist"))

    refused_name = ctx.unique_name("sim2real-sfnnoitem-bad-")
    got = _refusal(ctx, sfn, lambda: _create(sfn, refused_name, _writer(table, {}), role_arn))
    want = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The field 'Item' is "
        "required but was missing at /States/Write/Parameters'",
    )
    assert got == want, f"a putItem Task without Item: expected {want!r}, got {got!r}"

    refused_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{refused_name}"
    try:
        sfn.describe_state_machine(stateMachineArn=refused_arn)
        raise AssertionError("the refused state machine exists after its create was refused")
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert absent == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{refused_arn}'"), (
        f"reading the refused state machine gave {absent!r}"
    )

    key = f"row-{uuid.uuid4().hex}"
    row = {"pk": {"S": key}, "qty": {"N": "7"}}
    run_arn = sfn.start_execution(stateMachineArn=control,
                                  input=json.dumps({"row": row}))["executionArn"]
    desc = _finish(sfn, run_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"control execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    item = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
    assert item == row, f"the path-supplied Item wrote {item!r}, expected {row!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
