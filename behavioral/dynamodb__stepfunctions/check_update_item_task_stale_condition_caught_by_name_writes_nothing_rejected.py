"""update-item-task-stale-condition-caught-by-name-writes-nothing-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-task-stale-condition-caught-by-name-writes-nothing-rejected"
GROUP = "task_integrations"
SERVICES = ["dynamodb", "stepfunctions"]

_TAG = "update-item-stale-condition"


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
    name = ctx.unique_name("sim2real-xsvc-ddbcond-")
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
    iam.put_role_policy(RoleName=name, PolicyName="advance-stage",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="advance-stage"),
        "NoSuchEntity",
    ))
    return arn


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _make_table(ctx, ddb) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-ddbcond-")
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
    name = ctx.unique_name("sim2real-xsvc-ddbcond-")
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dynamodb:updateItem task whose ConditionExpression names a stale state is refused as
    DynamoDB.ConditionalCheckFailedException, caught by that name, and writes nothing.
    """
    ddb = ctx.client("dynamodb")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    definition = {
        "StartAt": "Advance",
        "States": {
            "Advance": {
                "Type": "Task",
                "Resource": "arn:aws:states:::dynamodb:updateItem",
                "Parameters": {
                    "TableName": table,
                    "Key": {"pk": {"S.$": "$.pk"}},
                    "UpdateExpression": "SET #st = :to",
                    "ConditionExpression": "#st = :from",
                    "ExpressionAttributeNames": {"#st": "stage"},
                    "ExpressionAttributeValues": {
                        ":from": {"S.$": "$.from"},
                        ":to": {"S.$": "$.to"},
                    },
                    "ReturnValues": "ALL_NEW",
                },
                "ResultSelector": {"stage.$": "$.Attributes.stage.S"},
                "ResultPath": "$.written",
                "Catch": [{
                    "ErrorEquals": ["DynamoDB.ConditionalCheckFailedException"],
                    "ResultPath": "$.refusal",
                    "Next": "Refused",
                }],
                "Next": "Moved",
            },
            "Moved": {"Type": "Pass", "Result": "moved", "ResultPath": "$.outcome", "End": True},
            "Refused": {"Type": "Pass", "Result": "refused", "ResultPath": "$.outcome",
                        "End": True},
        },
    }
    machine = _make_machine(ctx, sfn, definition, role_arn)

    doc = "order-7"
    ddb.put_item(TableName=table, Item={"pk": {"S": doc}, "stage": {"S": "draft"}})

    def stage_now() -> dict:
        got = ddb.get_item(TableName=table, Key={"pk": {"S": doc}}, ConsistentRead=True)
        return got.get("Item")

    # Positive control: the condition holds, so the update is written.
    _, first = _run(ctx, sfn, machine, {"pk": doc, "from": "draft", "to": "review"})
    assert first["status"] == "SUCCEEDED", (
        f"control run ended {first['status']!r}: {first.get('error')!r} {first.get('cause')!r}"
    )
    out = json.loads(first["output"])
    assert out.get("outcome") == "moved" and out.get("written") == {"stage": "review"}, (
        f"control run output was {out!r}; expected outcome 'moved' with stage 'review'"
    )
    assert stage_now() == {"pk": {"S": doc}, "stage": {"S": "review"}}, (
        f"after the control update the item read {stage_now()!r}"
    )

    # The break: the run still expects 'draft', which the item no longer holds.
    _, stale = _run(ctx, sfn, machine, {"pk": doc, "from": "draft", "to": "published"})
    assert stale["status"] == "SUCCEEDED", (
        f"stale run ended {stale['status']!r}: {stale.get('error')!r} {stale.get('cause')!r}; "
        "its Catch should have handled the refusal"
    )
    out = json.loads(stale["output"])
    assert out.get("outcome") == "refused" and "written" not in out, (
        f"stale run output was {out!r}; expected the Refused branch and no written result"
    )
    refusal = out["refusal"]
    cause = re.sub(r"Request ID: [0-9A-Z]+;", "Request ID: <id>;", refusal.get("Cause", ""))
    got = (refusal.get("Error"), cause)
    assert got == (
        "DynamoDB.ConditionalCheckFailedException",
        "The conditional request failed (Service: AmazonDynamoDBv2; Status Code: 400; "
        "Error Code: ConditionalCheckFailedException; Request ID: <id>; Proxy: null)",
    ), f"the caught refusal was {got!r}"
    assert stage_now() == {"pk": {"S": doc}, "stage": {"S": "review"}}, (
        f"the refused update changed the item to {stage_now()!r}"
    )

    # Restore: the same transition from the state the item really holds is written.
    _, fixed = _run(ctx, sfn, machine, {"pk": doc, "from": "review", "to": "published"})
    out = json.loads(fixed.get("output") or "{}")
    assert fixed["status"] == "SUCCEEDED" and out.get("outcome") == "moved", (
        f"the corrected run ended {fixed['status']!r} with output {out!r}"
    )
    assert stage_now() == {"pk": {"S": doc}, "stage": {"S": "published"}}, (
        f"after the corrected update the item read {stage_now()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
