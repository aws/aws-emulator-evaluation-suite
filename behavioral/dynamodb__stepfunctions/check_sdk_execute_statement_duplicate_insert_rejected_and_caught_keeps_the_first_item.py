"""sdk-execute-statement-duplicate-insert-rejected-and-caught-keeps-the-first-item."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-execute-statement-duplicate-insert-rejected-and-caught-keeps-the-first-item"
GROUP = "sdk-integration"
SERVICES = ["dynamodb", "stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_DUPLICATE = "DynamoDb.DuplicateItemException"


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


def _masked(text: str, *names: str) -> str:
    """``text`` with only the request id, the SDK attempt count and this run's names replaced."""
    text = re.sub(r"Request ID: [^;)]+", "Request ID: <id>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def _delete_machine(sfn, arn: str) -> None:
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


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _create_machine(ctx, sfn, name: str, definition: dict, role_arn: str) -> str:
    """CreateStateMachine (EXPRESS), retrying only while the new role is not yet assumable."""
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
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(sfn, a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _run(sfn, arn: str, payload: dict) -> dict:
    """StartSyncExecution, re-run while the new role or its inline policy is not yet in effect."""
    for attempt in range(8):
        out = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps(payload))
        cause = out.get("cause") or ""
        denied = out["status"] == "FAILED" and (
            "AccessDenied" in cause or "is not authorized to assume the provided role" in cause)
        if not denied or attempt == 7:
            return out
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _value(ddb, table: str, key: str):
    item = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
    return None if item is None else item["v"]["S"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL INSERT through the SDK task on an existing key fails as DuplicateItemException,
    which a Catch selects by that name, and the item the first INSERT wrote keeps its value.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.insert.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    table = ctx.unique_name("sim2real-xsvc-pqlins-")
    role = ctx.unique_name("sim2real-xsvc-pqlins-role-")
    machine = ctx.unique_name("sim2real-xsvc-pqlins-sm-")
    key = ctx.unique_name("order-")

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
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="partiql-insert", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PartiQLInsert",
                       "Resource": table_arn}],
    }))

    definition = {
        "StartAt": "Insert",
        "States": {
            "Insert": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:dynamodb:executeStatement",
                "Parameters": {"Statement": f"INSERT INTO \"{table}\" VALUE {{'pk': ?, 'v': ?}}",
                               "Parameters.$": "$.params"},
                "ResultPath": "$.result",
                "Catch": [{"ErrorEquals": [_DUPLICATE], "ResultPath": "$.caught",
                           "Next": "AlreadyThere"}],
                "End": True,
            },
            "AlreadyThere": {"Type": "Pass", "End": True},
        },
    }
    arn = _create_machine(ctx, sfn, machine, definition, role_arn)

    # Positive control: the first INSERT of the key succeeds and the table holds its value.
    first = _run(sfn, arn, {"params": [{"S": key}, {"S": "first"}]})
    assert first["status"] == "SUCCEEDED", (
        f"first INSERT ended {first['status']!r}: {first.get('error')!r} {first.get('cause')!r}")
    first_out = json.loads(first["output"])
    assert "caught" not in first_out, f"the first INSERT was caught: {first_out['caught']!r}"
    stored = _value(ddb, table, key)
    assert stored == "first", f"after the first INSERT the item's v is {stored!r}"

    # The same key again: the statement is refused and the Catch selects it by its error name.
    second = _run(sfn, arn, {"params": [{"S": key}, {"S": "second"}]})
    assert second["status"] == "SUCCEEDED", (
        f"the caught duplicate ended {second['status']!r}: {second.get('error')!r}")
    second_out = json.loads(second["output"])
    assert "result" not in second_out, f"the duplicate INSERT returned {second_out['result']!r}"
    caught = second_out.get("caught")
    assert isinstance(caught, dict) and caught.get("Error") == _DUPLICATE, (
        f"the Catch recorded {caught!r}, expected Error {_DUPLICATE!r}")
    cause = _masked(caught.get("Cause", ""), table, ctx.account)
    want = ("Duplicate primary key exists in table (Service: DynamoDb, Status Code: 400, "
            "Request ID: <id>) (SDK Attempt Count: <n>)")
    assert cause == want, f"the caught Cause reads {cause!r}, expected {want!r}"

    # The refused INSERT changed nothing: the independent read still sees the first value.
    stored = _value(ddb, table, key)
    assert stored == "first", f"after the refused INSERT the item's v is {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
