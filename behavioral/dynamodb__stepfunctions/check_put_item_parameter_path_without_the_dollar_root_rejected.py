"""put-item-parameter-path-without-the-dollar-root-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-parameter-path-without-the-dollar-root-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb", "stepfunctions"]

_REFUSED = (
    "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The value for the field 'N.$' "
    "must be a valid JSONPath or a valid intrinsic function call at /States/WriteCopy/Parameters'"
)


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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

    Its execution has ended by now, so nothing the deletion runs still uses the role.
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStateMachine refuses a DynamoDB putItem task whose `.$` parameter path lacks the $
    root and creates nothing; the $-rooted neighbour is accepted and copies the value it read.
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    table = ctx.unique_name("sim2real-xsvc-copy-")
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
    ddb.put_item(TableName=table, Item={"pk": {"S": "source"}, "qty": {"N": "37"}})

    role = ctx.unique_name("sim2real-xsvc-copysm-")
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
        RoleName=role, PolicyName="copy-rw",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
                           "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="copy-rw"), "NoSuchEntity"))

    def definition(qty_path: str) -> str:
        return json.dumps({
            "StartAt": "ReadSource",
            "States": {
                "ReadSource": {
                    "Type": "Task", "Resource": "arn:aws:states:::dynamodb:getItem",
                    "Parameters": {"TableName": table, "Key": {"pk": {"S": "source"}},
                                   "ConsistentRead": True},
                    "ResultSelector": {"qty.$": "$.Item.qty.N"},
                    "ResultPath": "$.read",
                    "Next": "WriteCopy",
                },
                "WriteCopy": {
                    "Type": "Task", "Resource": "arn:aws:states:::dynamodb:putItem",
                    "Parameters": {"TableName": table,
                                   "Item": {"pk": {"S": "copy"}, "qty": {"N.$": qty_path}}},
                    "ResultPath": None,
                    "End": True,
                },
            },
        })

    sm_name = ctx.unique_name("sim2real-xsvc-copysm-")
    sm_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{sm_name}"

    def create(qty_path: str) -> str:
        arn = sfn.create_state_machine(
            name=sm_name, definition=definition(qty_path), roleArn=role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        )["stateMachineArn"]
        ctx.on_cleanup(lambda: _delete_state_machine(sfn, arn))
        return arn

    got = _error(lambda: create("read.qty"))
    assert got == ("InvalidDefinition", _REFUSED), (
        f"a parameter path without the $ root gave {got!r}, expected InvalidDefinition {_REFUSED!r}"
    )
    absent = _error(lambda: sfn.describe_state_machine(stateMachineArn=sm_arn))
    assert absent == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{sm_arn}'"), (
        f"after the refused create, DescribeStateMachine gave {absent!r}"
    )

    created = create("$.read.qty")
    assert created == sm_arn, f"created state machine ARN has shape {created.split(':')[2:6]!r}"
    # fixed-wait: IAM exposes no signal that a new role is assumable by the Task's service call.
    time.sleep(15)

    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("copy-"), input="{}")["executionArn"]
    deadline = time.monotonic() + 120
    while (desc := sfn.describe_execution(executionArn=exec_arn))["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING after 120s")
        time.sleep(2)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    copy = ddb.get_item(TableName=table, Key={"pk": {"S": "copy"}}, ConsistentRead=True)
    assert copy.get("Item") == {"pk": {"S": "copy"}, "qty": {"N": "37"}}, (
        f"the copied item reads {copy.get('Item')!r}, expected qty 37"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
