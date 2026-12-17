"""sdk-query-task-paged-through-last-evaluated-key-reads-each-item-once-in-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-query-task-paged-through-last-evaluated-key-reads-each-item-once-in-order"
GROUP = "task_integrations"
SERVICES = ["dynamodb", "stepfunctions"]

_TAG = "sdk-query-paging"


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
    """A role Step Functions assumes, allowed only dynamodb:Query on the check's table."""
    name = ctx.unique_name("sim2real-xsvc-ddbpage-")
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
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:Query", "Resource": table_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="page-query",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="page-query"),
        "NoSuchEntity",
    ))
    return arn


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _make_table(ctx, ddb) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-ddbpage-")
    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "sk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                   {"AttributeName": "sk", "KeyType": "RANGE"}],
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
    name = ctx.unique_name("sim2real-xsvc-ddbpage-")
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


def _seed(ddb, table: str, pk: str, sks) -> None:
    for sk in sks:
        ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "sk": {"S": sk}})


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A workflow that feeds an aws-sdk dynamodb:query task's LastEvaluatedKey back as its
    ExclusiveStartKey reads every item of one partition once, in sort-key order, page by page.
    """
    ddb = ctx.client("dynamodb")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    query = {
        "TableName": table,
        "KeyConditionExpression": "pk = :p",
        "ExpressionAttributeValues": {":p": {"S": "{% $pk %}"}},
        "Limit": 2,
    }
    collect = {
        "keys": "{% $append($keys, $states.result.Items.sk.S) %}",
        "counts": "{% $append($counts, $states.result.Count) %}",
        "more": "{% $exists($states.result.LastEvaluatedKey) %}",
        "cursor": "{% $exists($states.result.LastEvaluatedKey) ? "
                  "$states.result.LastEvaluatedKey : {} %}",
    }
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Begin",
        "States": {
            "Begin": {
                "Type": "Pass",
                "Assign": {"pk": "{% $states.input.pk %}", "keys": [], "counts": []},
                "Next": "FirstPage",
            },
            "FirstPage": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:dynamodb:query",
                "Arguments": query,
                "Assign": collect,
                "Next": "MorePages",
            },
            "NextPage": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:dynamodb:query",
                "Arguments": {**query, "ExclusiveStartKey": "{% $cursor %}"},
                "Assign": collect,
                "Next": "MorePages",
            },
            "MorePages": {
                "Type": "Choice",
                "Choices": [
                    {"Condition": "{% $count($counts) >= 10 %}", "Next": "Runaway"},
                    {"Condition": "{% $more %}", "Next": "NextPage"},
                ],
                "Default": "Done",
            },
            "Runaway": {"Type": "Fail", "Error": "TooManyPages", "Cause": "paging did not end"},
            "Done": {
                "Type": "Succeed",
                "Output": {"keys": "{% $keys %}", "counts": "{% $counts %}"},
            },
        },
    }
    machine = _make_machine(ctx, sfn, definition, role_arn)

    wanted = [f"line-{i:02d}" for i in (4, 1, 5, 3, 2)]
    _seed(ddb, table, "basket-a", wanted)
    _seed(ddb, table, "basket-b", ["line-00", "line-09"])

    _, desc = _run(ctx, sfn, machine, {"pk": "basket-a"})
    assert desc["status"] == "SUCCEEDED", (
        f"paging run ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert out.get("keys") == sorted(wanted), (
        f"pages yielded sort keys {out.get('keys')!r}; expected each of {sorted(wanted)!r} once, "
        "ascending"
    )
    assert out.get("counts") == [2, 2, 1], (
        f"per-page Count was {out.get('counts')!r}; with Limit 2 over five items expected [2, 2, 1]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
