"""put-item-task-return-values-all-old-carries-replaced-item."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-task-return-values-all-old-carries-replaced-item"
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


def _machine(sfn, name: str, definition: dict, role_arn: str) -> str:
    """Create the state machine, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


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


def _put(table: str, path: str, result: str, nxt: str | None) -> dict:
    state = {
        "Type": "Task", "Resource": "arn:aws:states:::dynamodb:putItem",
        "Parameters": {
            "TableName": table,
            "Item": {"pk": {"S.$": path}, "rev": {"N": "2"}, "note": {"S": "replacement"}},
            "ReturnValues": "ALL_OLD",
        },
        "ResultPath": result,
    }
    state.update({"Next": nxt} if nxt else {"End": True})
    return state


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A putItem Task with ReturnValues ALL_OLD returns the item it overwrote as typed Attributes,
    returns no Attributes for a new key, and the table then holds the Task's items.
    """
    ddb = ctx.client("dynamodb")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-sfnallold-")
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

    role = ctx.unique_name("sim2real-sfnallold-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="put", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="put"),
                             "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new inline policy is effective; the retry still gates.
    time.sleep(10)

    existing, fresh = f"old-{uuid.uuid4().hex}", f"new-{uuid.uuid4().hex}"
    seeded = {"pk": {"S": existing}, "rev": {"N": "1"}, "note": {"S": "original"},
              "meta": {"M": {"team": {"S": "blue"}, "live": {"BOOL": True}}}}
    ddb.put_item(TableName=table, Item=seeded)

    definition = {"StartAt": "Replace", "States": {
        "Replace": _put(table, "$.existing", "$.replaced", "Insert"),
        "Insert": _put(table, "$.fresh", "$.inserted", None),
    }}
    machine = _machine(sfn, ctx.unique_name("sim2real-sfnallold-"), definition, role_arn)
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine),
                             "StateMachineDoesNotExist"))

    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps({"existing": existing, "fresh": fresh}))
    desc = _finish(sfn, execution["executionArn"])
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    old = out["replaced"].get("Attributes")
    assert old == seeded, f"ALL_OLD over an existing key returned {old!r}, expected {seeded!r}"
    assert "Attributes" not in out["inserted"], (
        f"ALL_OLD on a new key returned Attributes: {out['inserted'].get('Attributes')!r}"
    )

    want = {"rev": {"N": "2"}, "note": {"S": "replacement"}}
    for key in (existing, fresh):
        item = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
        assert item == {"pk": {"S": key}, **want}, (
            f"after the Task the item holds {item!r}; the overwrite must replace every attribute"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
