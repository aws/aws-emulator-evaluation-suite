"""sdk-execute-statement-select-returns-the-typed-item-the-table-api-wrote."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-execute-statement-select-returns-the-typed-item-the-table-api-wrote"
GROUP = "sdk-integration"
SERVICES = ["dynamodb", "stepfunctions"]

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


def _gone_machine(sfn, arn: str) -> None:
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


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _express_machine(ctx, sfn, name: str, definition: dict, role_arn: str) -> str:
    """An EXPRESS machine; CreateStateMachine is retried only while the role is not assumable."""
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
        ctx.on_cleanup(_teardown(lambda a=arn: _gone_machine(sfn, a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _execute(sfn, arn: str, payload: dict) -> dict:
    """StartSyncExecution, repeated only while the new role or its policy is not in effect yet."""
    for attempt in range(8):
        out = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps(payload))
        cause = out.get("cause") or ""
        pending = out["status"] == "FAILED" and (
            "AccessDenied" in cause or "is not authorized to assume the provided role" in cause)
        if not pending or attempt == 7:
            return out
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL SELECT through the SDK task returns just the item PutItem wrote at its key, typed
    as stored, except that BOOL, NULL and SS come back under the keys Bool, Nul and Ss.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.select.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    table = ctx.unique_name("sim2real-xsvc-pqlsel-")
    role = ctx.unique_name("sim2real-xsvc-pqlsel-role-")
    machine = ctx.unique_name("sim2real-xsvc-pqlsel-sm-")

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

    wanted = {
        "pk": {"S": "basket-7"},
        "qty": {"N": "12.5"},
        "paid": {"BOOL": True},
        "note": {"NULL": True},
        "lines": {"L": [{"S": "apple"}, {"N": "3"}]},
        "ship": {"M": {"city": {"S": "Springfield"}, "zip": {"N": "1234"}}},
        "labels": {"SS": ["fresh", "local"]},
    }
    other = {"pk": {"S": "basket-8"}, "qty": {"N": "1"}}
    ddb.put_item(TableName=table, Item=wanted)
    ddb.put_item(TableName=table, Item=other)

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": role}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="partiql-select", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PartiQLSelect",
                       "Resource": table_arn}],
    }))

    definition = {
        "StartAt": "Select",
        "States": {
            "Select": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:dynamodb:executeStatement",
                "Parameters": {"Statement": f"SELECT * FROM \"{table}\" WHERE pk = ?",
                               "Parameters.$": "$.params", "ConsistentRead": True},
                "ResultSelector": {"items.$": "$.Items"},
                "End": True,
            },
        },
    }
    arn = _express_machine(ctx, sfn, machine, definition, role_arn)

    done = _execute(sfn, arn, {"params": [{"S": "basket-7"}]})
    assert done["status"] == "SUCCEEDED", (
        f"the SELECT ended {done['status']!r}: {done.get('error')!r} {done.get('cause')!r}")
    items = json.loads(done["output"])["items"]
    assert len(items) == 1, f"the SELECT returned {len(items)} items: {items!r}"
    got = dict(items[0])
    labels = got.pop("labels", None)
    # The task result names BOOL, NULL and SS members Bool, Nul and Ss; S, N, L and M keep theirs.
    want = {k: v for k, v in wanted.items() if k != "labels"}
    want["paid"] = {"Bool": True}
    want["note"] = {"Nul": True}
    assert got == want, f"the SELECT returned {got!r}, expected {want!r}"
    # A string set is unordered: compare it as a set under its one type key.
    assert isinstance(labels, dict) and list(labels) == ["Ss"], f"labels came back as {labels!r}"
    assert sorted(labels["Ss"]) == ["fresh", "local"], f"labels holds {labels['Ss']!r}"

    # A key no item has selects nothing, while GetItem still reads the item written first.
    empty = _execute(sfn, arn, {"params": [{"S": "basket-9"}]})
    assert empty["status"] == "SUCCEEDED", f"the empty SELECT ended {empty['status']!r}"
    none = json.loads(empty["output"])["items"]
    assert none == [], f"a SELECT of an absent key returned {none!r}"
    read = ddb.get_item(TableName=table, Key={"pk": {"S": "basket-7"}}, ConsistentRead=True)
    assert read.get("Item", {}).get("qty") == {"N": "12.5"}, f"GetItem read {read.get('Item')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
