"""update-item-task-atomic-add-counts-each-execution-and-returns-only-updated-attributes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-task-atomic-add-counts-each-execution-and-returns-only-updated-attributes"
GROUP = "task_integrations"
SERVICES = ["dynamodb", "stepfunctions"]

_TAG = "update-item-atomic-add"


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


def _make_role(ctx, iam, table_arn: str) -> str:
    """A role Step Functions assumes, allowed only dynamodb:UpdateItem on the check's table."""
    name = ctx.unique_name("sim2real-xsvc-ddbadd-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": table_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="update-counter",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="update-counter"),
        "NoSuchEntity",
    ))
    return arn


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _make_table(ctx, ddb) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-ddbadd-")
    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    return name, arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it reads DELETING or gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 40 s after its delete")


def _make_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create the state machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-xsvc-ddbadd-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": _TAG}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(_teardown(lambda: _drop_machine(sfn, arn), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("state machine was never created")


def _finish(sfn, exec_arn: str) -> dict:
    deadline = time.monotonic() + 120
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 120 s: {desc['status']!r}")
        time.sleep(1)


def _run(ctx, sfn, machine_arn: str, payload: dict) -> tuple[str, dict]:
    """Run one execution to its end; an AccessDenied from a role still propagating is re-run."""
    for attempt in range(6):
        name = ctx.unique_name("run-")
        exec_arn = sfn.start_execution(
            stateMachineArn=machine_arn, name=name, input=json.dumps(payload)
        )["executionArn"]
        desc = _finish(sfn, exec_arn)
        cause = desc.get("cause") or ""
        denied = desc["status"] == "FAILED" and (
            "AccessDenied" in cause or "is not authorized to assume" in cause
        )
        if not denied or attempt == 5:
            return name, desc
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("no execution ran")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each run of a dynamodb:updateItem task with ADD increments one item atomically, and
    ReturnValues UPDATED_NEW hands the workflow only the attributes that update wrote.
    """
    ddb = ctx.client("dynamodb")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    definition = {
        "StartAt": "Bump",
        "States": {
            "Bump": {
                "Type": "Task",
                "Resource": "arn:aws:states:::dynamodb:updateItem",
                "Parameters": {
                    "TableName": table,
                    "Key": {"pk": {"S.$": "$.pk"}},
                    "UpdateExpression": "ADD hits :one SET lastRun = :run",
                    "ExpressionAttributeValues": {
                        ":one": {"N": "1"},
                        ":run": {"S.$": "$$.Execution.Name"},
                    },
                    "ReturnValues": "UPDATED_NEW",
                },
                "ResultSelector": {"attrs.$": "$.Attributes"},
                "End": True,
            }
        },
    }
    machine = _make_machine(ctx, sfn, definition, role_arn)

    counter = "counter-a"
    bystander = "counter-b"
    ddb.put_item(TableName=table, Item={"pk": {"S": bystander}, "hits": {"N": "40"}})

    names = []
    for expected in (1, 2, 3):
        name, desc = _run(ctx, sfn, machine, {"pk": counter})
        assert desc["status"] == "SUCCEEDED", (
            f"run {expected} ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
        )
        attrs = json.loads(desc["output"])["attrs"]
        assert attrs == {"hits": {"N": str(expected)}, "lastRun": {"S": name}}, (
            f"run {expected} returned Attributes {attrs!r}; expected only the updated hits "
            f"{expected} and lastRun naming that run"
        )
        names.append(name)

    item = ddb.get_item(TableName=table, Key={"pk": {"S": counter}}, ConsistentRead=True)
    assert item.get("Item") == {
        "pk": {"S": counter}, "hits": {"N": "3"}, "lastRun": {"S": names[-1]},
    }, f"after three runs the counter item read back as {item.get('Item')!r}"

    other = ddb.get_item(TableName=table, Key={"pk": {"S": bystander}}, ConsistentRead=True)
    assert other.get("Item") == {"pk": {"S": bystander}, "hits": {"N": "40"}}, (
        f"an item no run addressed changed to {other.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
