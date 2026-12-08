"""sdk-query-all-projected-attributes-without-index-name-fails-the-task-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-query-all-projected-attributes-without-index-name-fails-the-task-rejected"
GROUP = "sdk-integration-errors"
SERVICES = ["dynamodb", "stepfunctions"]

INDEX = "by-rank"
ROWS = {"s1": ("10", "first body"), "s2": ("20", "second body")}


def _machine(table: str) -> str:
    """A Choice picks one of three Query tasks that differ only in Select and IndexName."""
    def query(**extra) -> dict:
        return {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:dynamodb:query",
                "Parameters": {"TableName": table, "KeyConditionExpression": "grp = :g",
                               "ExpressionAttributeValues": {":g": {"S": "box"}}, **extra},
                "ResultSelector": {"items.$": "$.Items"}, "End": True}

    return json.dumps({
        "StartAt": "Pick",
        "States": {
            "Pick": {"Type": "Choice", "Choices": [
                {"Variable": "$.mode", "StringEquals": "plain", "Next": "Plain"},
                {"Variable": "$.mode", "StringEquals": "index", "Next": "Indexed"}],
                "Default": "TableProjected"},
            "Plain": query(ConsistentRead=True),
            "Indexed": query(IndexName=INDEX, Select="ALL_PROJECTED_ATTRIBUTES"),
            "TableProjected": query(Select="ALL_PROJECTED_ATTRIBUTES"),
        },
    })


def _guarded(fn, *gone: str):
    """Cleanup wrapper: a code in ``gone`` means the resource is already deleted."""
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _purge_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _purge_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _execute(sfn, arn: str, mode: str) -> dict:
    res = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps({"mode": mode}))
    return {"status": res["status"], "output": json.loads(res.get("output") or "null"),
            "error": res.get("error"), "cause": res.get("cause")}


def _flatten(result: dict):
    """``{sk: {attribute: value}}`` from a succeeded execution's items, else None."""
    if result["status"] != "SUCCEEDED":
        return None
    return {i["sk"]["S"]: {k: next(iter(v.values())) for k, v in i.items()}
            for i in result["output"]["items"]}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An SDK Query task selecting ALL_PROJECTED_ATTRIBUTES on the base table fails the execution
    with DynamoDB's validation error, while the same task naming a keys-only index returns only the
    projected attributes and the table Query without Select returns every attribute.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Query.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    table = ctx.unique_name("sim2real-xsvc-sfnqry-")
    role = ctx.unique_name("sim2real-xsvc-sfnqry-")
    name = ctx.unique_name("sim2real-xsvc-sfnqry-")
    tagset = [{"Key": "sim2real", "Value": CHECK}]

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=tagset,
        AttributeDefinitions=[{"AttributeName": "grp", "AttributeType": "S"},
                              {"AttributeName": "sk", "AttributeType": "S"},
                              {"AttributeName": "rank", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "grp", "KeyType": "HASH"},
                   {"AttributeName": "sk", "KeyType": "RANGE"}],
        GlobalSecondaryIndexes=[{
            "IndexName": INDEX,
            "KeySchema": [{"AttributeName": "grp", "KeyType": "HASH"},
                          {"AttributeName": "rank", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"}}])
    ctx.on_cleanup(_guarded(lambda: _purge_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for sk, (rank, body) in ROWS.items():
        ddb.put_item(TableName=table, Item={"grp": {"S": "box"}, "sk": {"S": sk},
                                            "rank": {"S": rank}, "body": {"S": body}})

    iam.create_role(
        RoleName=role, Tags=tagset,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))
    ctx.on_cleanup(_guarded(lambda: _purge_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="query-table-and-index",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Query",
            "Resource": [table_arn, f"{table_arn}/index/{INDEX}"]}]}))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    # A role just created may be refused by CreateStateMachine until IAM propagates.
    arn = None
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_machine(table), roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 16.0))
    ctx.on_cleanup(_guarded(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                            "StateMachineDoesNotExist"))

    full = {sk: {"grp": "box", "sk": sk, "rank": rank, "body": body}
            for sk, (rank, body) in ROWS.items()}
    # The task can use the role only after IAM propagates, so the plain Query is retried.
    for attempt in range(8):
        plain = _execute(sfn, arn, "plain")
        if _flatten(plain) == full or attempt == 7:
            break
        time.sleep(min(2.0 * 2 ** attempt, 16.0))
    assert _flatten(plain) == full, f"the plain table Query returned {plain!r}, expected {full!r}"

    # The index is written asynchronously, so its Query is read until both keys appear.
    keys_only = {sk: {"grp": "box", "sk": sk, "rank": rank} for sk, (rank, _) in ROWS.items()}
    for attempt in range(8):
        indexed = _execute(sfn, arn, "index")
        if _flatten(indexed) == keys_only or attempt == 7:
            break
        time.sleep(min(2.0 * 2 ** attempt, 16.0))
    assert _flatten(indexed) == keys_only, (
        f"the indexed projected Query returned {indexed!r}, expected {keys_only!r}")

    refused = _execute(sfn, arn, "table")
    cause = re.sub(r"Request ID: [A-Za-z0-9-]+", "Request ID: <id>", refused["cause"] or "")
    # The SDK attempt count varies with retries, so only its presence is graded.
    cause = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", cause)
    got = (refused["status"], refused["error"], cause)
    want = (
        "FAILED", "DynamoDb.DynamoDbException",
        "1 validation error detected: ALL_PROJECTED_ATTRIBUTES can be used only when Querying "
        "using an IndexName (Service: DynamoDb, Status Code: 400, Request ID: <id>) "
        "(SDK Attempt Count: <n>)",
    )
    assert got == want, f"the table-level projected Query ended {got!r}, expected {want!r}"
    assert refused["output"] is None, f"the failed execution still produced {refused['output']!r}"

    again = _execute(sfn, arn, "index")
    assert _flatten(again) == keys_only, (
        f"after the failure the indexed Query returned {again!r}, expected {keys_only!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
